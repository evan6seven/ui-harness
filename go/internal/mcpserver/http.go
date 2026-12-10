package mcpserver

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/ui-harness/go/internal/oauthproxy"
	"github.com/browser-use/ui-harness/go/internal/paths"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	for item := range strings.SplitSeq(v, ",") {
		if trimmed := strings.TrimSpace(item); trimmed != "" {
			*s = append(*s, trimmed)
		}
	}
	return nil
}

// HTTPConfig configures the Streamable HTTP MCP transport and OAuth 2.1 OIDC proxy.
type HTTPConfig struct {
	ListenAddr string
	MCPPath    string
	Stateless  bool
	OAuth      oauthproxy.Config
}

func parseMCPFlags(args []string) (httpMode bool, cfg HTTPConfig, err error) {
	fs := flag.NewFlagSet("mcp", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	listen := fs.String("http", os.Getenv("UI_HARNESS_HTTP_ADDR"), "serve MCP over Streamable HTTP on host:port (requires OIDC flags)")
	mcpPath := fs.String("mcp-path", envOr("UI_HARNESS_MCP_PATH", "/mcp"), "Streamable HTTP MCP endpoint path")
	publicURL := fs.String("public-url", os.Getenv("UI_HARNESS_PUBLIC_URL"), "external origin URL (e.g. https://ui-harness-mcp.example.ts.net)")
	issuer := fs.String("oidc-issuer", os.Getenv("UI_HARNESS_OIDC_ISSUER"), "upstream OIDC issuer URL (e.g. https://idp.example.ts.net)")
	clientID := fs.String("oidc-client-id", os.Getenv("UI_HARNESS_OIDC_CLIENT_ID"), "upstream OIDC client_id")
	clientSecret := fs.String("oidc-client-secret", os.Getenv("UI_HARNESS_OIDC_CLIENT_SECRET"), "upstream OIDC client_secret")
	clientFile := fs.String("oidc-client-file", os.Getenv("UI_HARNESS_OIDC_CLIENT_FILE"), "JSON file containing upstream OIDC client_id and client_secret")
	tokenAuthMethod := fs.String("oidc-token-auth-method", envOr("UI_HARNESS_OIDC_TOKEN_AUTH_METHOD", "client_secret_post"), "upstream OIDC token auth method (client_secret_post or client_secret_basic)")
	scopesRaw := fs.String("oidc-scopes", envOr("UI_HARNESS_OIDC_SCOPES", "openid"), "comma-separated OIDC scopes")
	ownerSubjectRaw := fs.String("owner-subject", os.Getenv("UI_HARNESS_OWNER_SUBJECT"), "comma-separated allowed upstream OIDC sub claims")
	ownerSubjectFile := fs.String("owner-subject-file", os.Getenv("UI_HARNESS_OWNER_SUBJECT_FILE"), "file with allowed upstream OIDC sub claims (one per line)")
	stateDir := fs.String("state-dir", os.Getenv("UI_HARNESS_OAUTH_STATE_DIR"), "directory for durable OAuth client/token state")
	signingKeyFile := fs.String("signing-key-file", os.Getenv("UI_HARNESS_SIGNING_KEY_FILE"), "file containing HMAC signing key for downstream JWTs")
	stateless := fs.Bool("stateless", true, "run Streamable HTTP in stateless mode (recommended for cloud MCP clients)")
	noConsent := fs.Bool("no-consent", false, "skip HTML consent page before upstream OIDC redirect")
	noDefaultLoopback := fs.Bool("no-default-loopback-redirects", false, "do not automatically allow loopback redirect URIs")

	var redirects stringList
	var cimdURLs stringList
	fs.Var(&redirects, "allowed-redirect-uri", "allowed downstream OAuth redirect URI or wildcard pattern (repeatable)")
	fs.Var(&cimdURLs, "allowed-cimd-url", "allowed Client Identifier Metadata Document URL or wildcard pattern (repeatable)")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			fs.SetOutput(os.Stderr)
			fs.Usage()
			return false, HTTPConfig{}, flag.ErrHelp
		}
		return false, HTTPConfig{}, err
	}
	if fs.NArg() > 0 {
		return false, HTTPConfig{}, fmt.Errorf("unexpected arguments: %v", fs.Args())
	}

	if strings.TrimSpace(*listen) == "" {
		return false, HTTPConfig{}, nil
	}

	cid, csec := strings.TrimSpace(*clientID), strings.TrimSpace(*clientSecret)
	if *clientFile != "" {
		fid, fsec, err := oauthproxy.LoadClientFile(*clientFile)
		if err != nil {
			return false, HTTPConfig{}, err
		}
		if cid == "" {
			cid = fid
		}
		if csec == "" {
			csec = fsec
		}
	}

	var owners []string
	if *ownerSubjectRaw != "" {
		for s := range strings.SplitSeq(*ownerSubjectRaw, ",") {
			if t := strings.TrimSpace(s); t != "" {
				owners = append(owners, t)
			}
		}
	}
	if *ownerSubjectFile != "" {
		fileOwners, err := oauthproxy.LoadSubjectsFile(*ownerSubjectFile)
		if err != nil {
			return false, HTTPConfig{}, err
		}
		owners = append(owners, fileOwners...)
	}

	var scopes []string
	for s := range strings.SplitSeq(*scopesRaw, ",") {
		if t := strings.TrimSpace(s); t != "" {
			scopes = append(scopes, t)
		}
	}

	if envRedirects := os.Getenv("UI_HARNESS_ALLOWED_REDIRECT_URIS"); envRedirects != "" {
		_ = redirects.Set(envRedirects)
	}
	if !*noDefaultLoopback {
		redirects = append(append([]string(nil), oauthproxy.DefaultAllowedRedirectURIs...), redirects...)
	}

	if envCIMD := os.Getenv("UI_HARNESS_ALLOWED_CIMD_URLS"); envCIMD != "" {
		_ = cimdURLs.Set(envCIMD)
	}

	sDir := strings.TrimSpace(*stateDir)
	if sDir == "" {
		sDir = filepath.Join(paths.Home(), "oauth")
	}

	var signingKey []byte
	if *signingKeyFile != "" {
		signingKey, err = oauthproxy.LoadOrCreateSigningKey(*signingKeyFile, sDir)
		if err != nil {
			return false, HTTPConfig{}, err
		}
	}

	cfg = HTTPConfig{
		ListenAddr: strings.TrimSpace(*listen),
		MCPPath:    strings.TrimSpace(*mcpPath),
		Stateless:  *stateless,
		OAuth: oauthproxy.Config{
			PublicURL:               strings.TrimSpace(*publicURL),
			MCPPath:                 strings.TrimSpace(*mcpPath),
			Issuer:                  strings.TrimSpace(*issuer),
			ClientID:                cid,
			ClientSecret:            csec,
			UpstreamTokenAuthMethod: strings.TrimSpace(*tokenAuthMethod),
			Scopes:                  scopes,
			OwnerSubjects:           owners,
			AllowedRedirectURIs:     redirects,
			AllowedCIMDURLs:         cimdURLs,
			StateDir:                sDir,
			SigningKey:              signingKey,
			RequireConsentDisabled:  *noConsent,
		},
	}
	return true, cfg, nil
}

func envOr(name, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return fallback
}

// NewHTTPHandler constructs the full Streamable HTTP + OAuth 2.1 handler.
func NewHTTPHandler(server *mcp.Server, proxy *oauthproxy.Proxy, cfg HTTPConfig) http.Handler {
	mcpPath := cfg.MCPPath
	if mcpPath == "" {
		mcpPath = "/mcp"
	}
	if !strings.HasPrefix(mcpPath, "/") {
		mcpPath = "/" + mcpPath
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}` + "\n"))
	})

	proxy.RegisterRoutes(mux)

	mcpHandler := mcp.NewStreamableHTTPHandler(
		func(*http.Request) *mcp.Server { return server },
		&mcp.StreamableHTTPOptions{
			Stateless:                  cfg.Stateless,
			DisableLocalhostProtection: true, // Host check is enforced by hostProtectionMiddleware below.
		},
	)
	protectedMCP := proxy.RequireAuth(mcpHandler)
	mux.Handle(mcpPath, protectedMCP)
	mux.Handle(mcpPath+"/", protectedMCP)

	return hostProtectionMiddleware(cfg.OAuth.PublicURL, corsMiddleware(mux))
}

func hostProtectionMiddleware(publicURL string, next http.Handler) http.Handler {
	allowedHosts := map[string]bool{
		"localhost": true,
		"127.0.0.1": true,
		"::1":       true,
	}
	if u, err := url.Parse(publicURL); err == nil && u.Hostname() != "" {
		allowedHosts[strings.ToLower(u.Hostname())] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		} else {
			host = strings.Trim(host, "[]")
		}
		if !allowedHosts[strings.ToLower(host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/consent" {
			next.ServeHTTP(w, r)
			return
		}
		if origin := r.Header.Get("Origin"); origin != "" {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id")
			w.Header().Set("Access-Control-Expose-Headers", "Mcp-Session-Id, WWW-Authenticate")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusNoContent)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func runHTTP(ctx context.Context, server *mcp.Server, cfg HTTPConfig) error {
	proxy, err := oauthproxy.New(cfg.OAuth)
	if err != nil {
		return err
	}
	handler := NewHTTPHandler(server, proxy, cfg)

	sigCtx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{
		Addr:              cfg.ListenAddr,
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	ln, err := (&net.ListenConfig{}).Listen(sigCtx, "tcp", cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen %s: %w", cfg.ListenAddr, err)
	}
	_, _ = fmt.Fprintf(os.Stderr, "ui-harness mcp: listening on http://%s%s (public %s, oidc %s)\n",
		ln.Addr().String(), cfg.MCPPath, cfg.OAuth.PublicURL, cfg.OAuth.Issuer)

	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.Serve(ln)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-sigCtx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
		return nil
	}
}
