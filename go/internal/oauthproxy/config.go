// Package oauthproxy implements an OAuth 2.1 authorization server and OIDC proxy
// for exposing ui-harness over Streamable HTTP MCP.
//
// It serves RFC 9728 Protected Resource Metadata, RFC 8414 Authorization Server
// Metadata, RFC 7591 Dynamic Client Registration, Client Identifier Metadata
// Documents (CIMD, including private_key_jwt and none), PKCE S256, an explicit
// CSRF-protected consent screen, upstream OIDC login (such as Tailscale tsidp)
// with RS256/ES256 ID-token verification and owner subject enforcement, and
// rotating refresh tokens.
package oauthproxy

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DefaultAllowedRedirectURIs permits loopback callbacks for local MCP tools.
var DefaultAllowedRedirectURIs = []string{
	"http://127.0.0.1:*/*",
	"http://localhost:*/*",
	"http://[::1]:*/*",
}

// Config configures an OIDC-backed OAuth 2.1 proxy.
type Config struct {
	// PublicURL is the external origin where clients reach this server
	// (e.g. "https://ui-harness-mcp.merino-alioth.ts.net").
	PublicURL string

	// MCPPath is the Streamable HTTP MCP endpoint path (default "/mcp").
	MCPPath string

	// Issuer is the upstream OIDC issuer URL (e.g. "https://idp.merino-alioth.ts.net").
	Issuer string

	// ClientID and ClientSecret authenticate this proxy to the upstream OIDC provider.
	ClientID     string
	ClientSecret string

	// UpstreamTokenAuthMethod is "client_secret_post" (default) or "client_secret_basic".
	UpstreamTokenAuthMethod string

	// Scopes requested from the upstream OIDC provider and advertised downstream.
	// Defaults to ["openid"].
	Scopes []string

	// OwnerSubjects restricts login and access tokens to these upstream "sub"
	// claims when non-empty.
	OwnerSubjects []string

	// AllowedRedirectURIs restricts downstream OAuth client redirect_uris.
	// Wildcards ("*") are matched per URL component. Defaults to loopback URIs.
	AllowedRedirectURIs []string

	// AllowedCIMDURLs restricts Client Identifier Metadata Document (CIMD)
	// client_id URLs that this proxy will fetch (e.g. "https://chatgpt.com/oauth/*/client.json").
	// If empty, CIMD is disabled so no outbound metadata fetches are made.
	AllowedCIMDURLs []string

	// StateDir persists registered clients, hashed refresh tokens, and an
	// auto-generated signing key (0700/0600). If empty, state is kept in memory.
	StateDir string

	// SigningKey signs downstream HS256 JWT access tokens. If empty, it is loaded
	// from or generated at <StateDir>/signing-key (or randomly generated in memory).
	SigningKey []byte

	// RequireConsent shows an HTML approval page before redirecting to the
	// upstream OIDC provider. Defaults to true when RequireConsentDisabled is false.
	RequireConsentDisabled bool

	// AccessTokenTTL defaults to 1 hour.
	AccessTokenTTL time.Duration

	// RefreshTokenTTL defaults to 30 days.
	RefreshTokenTTL time.Duration

	// HTTPClient is used for upstream OIDC discovery, JWKS, and token requests.
	HTTPClient *http.Client

	// CIMDClient overrides the outbound HTTP client used to fetch CIMD documents
	// and client JWKS. When nil, an SSRF-safe client blocking private IPs is used.
	CIMDClient *http.Client

	// AllowInsecureHTTPForTest allows http:// CIMD/JWKS URLs in unit tests only.
	AllowInsecureHTTPForTest bool
}

func (c *Config) normalize() error {
	c.PublicURL = strings.TrimRight(strings.TrimSpace(c.PublicURL), "/")
	if c.PublicURL == "" {
		return errors.New("oauthproxy: PublicURL is required")
	}
	pub, err := url.Parse(c.PublicURL)
	if err != nil || (pub.Scheme != "https" && pub.Scheme != "http") || pub.Host == "" {
		return fmt.Errorf("oauthproxy: invalid PublicURL %q", c.PublicURL)
	}
	if pub.Path != "" && pub.Path != "/" {
		return fmt.Errorf("oauthproxy: PublicURL must be an origin without a path: %q", c.PublicURL)
	}

	c.MCPPath = strings.TrimSpace(c.MCPPath)
	if c.MCPPath == "" {
		c.MCPPath = "/mcp"
	}
	if !strings.HasPrefix(c.MCPPath, "/") {
		c.MCPPath = "/" + c.MCPPath
	}

	c.Issuer = strings.TrimRight(strings.TrimSpace(c.Issuer), "/")
	if c.Issuer == "" {
		return errors.New("oauthproxy: OIDC Issuer is required")
	}
	iss, err := url.Parse(c.Issuer)
	if err != nil || (iss.Scheme != "https" && iss.Scheme != "http") || iss.Host == "" {
		return fmt.Errorf("oauthproxy: invalid OIDC Issuer %q", c.Issuer)
	}

	if strings.TrimSpace(c.ClientID) == "" {
		return errors.New("oauthproxy: OIDC ClientID is required")
	}
	if strings.TrimSpace(c.ClientSecret) == "" {
		return errors.New("oauthproxy: OIDC ClientSecret is required")
	}

	if c.UpstreamTokenAuthMethod == "" {
		c.UpstreamTokenAuthMethod = "client_secret_post"
	}
	switch c.UpstreamTokenAuthMethod {
	case "client_secret_post", "client_secret_basic":
	default:
		return fmt.Errorf("oauthproxy: unsupported UpstreamTokenAuthMethod %q", c.UpstreamTokenAuthMethod)
	}

	if len(c.Scopes) == 0 {
		c.Scopes = []string{"openid"}
	}
	if len(c.AllowedRedirectURIs) == 0 {
		c.AllowedRedirectURIs = append([]string(nil), DefaultAllowedRedirectURIs...)
	}
	if c.AccessTokenTTL <= 0 {
		c.AccessTokenTTL = time.Hour
	}
	if c.RefreshTokenTTL <= 0 {
		c.RefreshTokenTTL = 30 * 24 * time.Hour
	}
	if c.HTTPClient == nil {
		c.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if len(c.SigningKey) == 0 {
		key, err := LoadOrCreateSigningKey("", c.StateDir)
		if err != nil {
			return err
		}
		c.SigningKey = key
	}
	return nil
}

// ResourceURL returns the canonical protected resource URL (PublicURL + MCPPath).
func (c Config) ResourceURL() string {
	return strings.TrimRight(c.PublicURL, "/") + c.MCPPath
}

// LoadClientFile reads {"client_id": ..., "client_secret": ...} from path.
func LoadClientFile(path string) (clientID, clientSecret string, err error) {
	data, err := os.ReadFile(path) //nolint:gosec // Explicitly configured credentials file path.
	if err != nil {
		return "", "", fmt.Errorf("read OIDC client file: %w", err)
	}
	var doc struct {
		ClientID     string `json:"client_id"`
		ClientSecret string `json:"client_secret"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return "", "", fmt.Errorf("parse OIDC client file: %w", err)
	}
	if doc.ClientID == "" || doc.ClientSecret == "" {
		return "", "", errors.New("OIDC client file must contain client_id and client_secret")
	}
	return doc.ClientID, doc.ClientSecret, nil
}

// LoadOrCreateSigningKey loads a signing key from keyPath, or from
// <stateDir>/signing-key (creating one with 0600 permissions if absent).
// If both paths are empty, it returns an ephemeral 32-byte random key.
func LoadOrCreateSigningKey(keyPath, stateDir string) ([]byte, error) {
	path := strings.TrimSpace(keyPath)
	if path == "" && strings.TrimSpace(stateDir) != "" {
		path = filepath.Join(stateDir, "signing-key")
	}
	if path == "" {
		raw := make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate signing key: %w", err)
		}
		return raw, nil
	}
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // Explicitly configured signing key path.
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" {
			return nil, fmt.Errorf("signing key file %s is empty", path)
		}
		return []byte(trimmed), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read signing key %s: %w", path, err)
	}
	if keyPath != "" {
		return nil, fmt.Errorf("signing key file %s does not exist", path)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create state dir: %w", err)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("generate signing key: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	if err := writeFileAtomic(path, []byte(encoded+"\n"), 0o600); err != nil {
		return nil, fmt.Errorf("write signing key: %w", err)
	}
	return []byte(encoded), nil
}

// LoadSubjectsFile reads non-empty lines (ignoring "#" comments) from path.
func LoadSubjectsFile(path string) ([]string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // Explicitly configured owner subject file path.
	if err != nil {
		return nil, fmt.Errorf("read owner subject file: %w", err)
	}
	var out []string
	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("owner subject file %s contains no subjects", path)
	}
	return out, nil
}
