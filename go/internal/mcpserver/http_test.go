package mcpserver

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/browser-use/ui-harness/go/internal/assets"
	"github.com/browser-use/ui-harness/go/internal/oauthproxy"
)

type bearerRoundTripper struct {
	token string
	base  http.RoundTripper
}

func (b bearerRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	clone.Header.Set("Authorization", "Bearer "+b.token)
	return b.base.RoundTrip(clone)
}

func TestStreamableHTTPWithOAuth21OIDC(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var oidcSrv *httptest.Server
	var lastNonce string
	oidcMux := http.NewServeMux()
	oidcMux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 oidcSrv.URL,
			"authorization_endpoint": oidcSrv.URL + "/authorize",
			"token_endpoint":         oidcSrv.URL + "/token",
			"jwks_uri":               oidcSrv.URL + "/jwks.json",
		})
	})
	oidcMux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]any{{
				"kty": "RSA",
				"use": "sig",
				"alg": "RS256",
				"kid": "k1",
				"n":   base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
				"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
			}},
		})
	})
	oidcMux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		lastNonce = q.Get("nonce")
		u, _ := url.Parse(q.Get("redirect_uri"))
		rq := u.Query()
		rq.Set("code", "oidc-code")
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	oidcMux.HandleFunc("POST /token", func(w http.ResponseWriter, _ *http.Request) {
		now := time.Now().Unix()
		hdr, _ := json.Marshal(map[string]string{"alg": "RS256", "typ": "JWT", "kid": "k1"})
		pay, _ := json.Marshal(map[string]any{
			"iss":   oidcSrv.URL,
			"sub":   "owner-1",
			"aud":   "cid",
			"iat":   now,
			"exp":   now + 300,
			"nonce": lastNonce,
		})
		in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
		sum := sha256.Sum256([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, rsaKey, crypto.SHA256, sum[:])
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"id_token": in + "." + base64.RawURLEncoding.EncodeToString(sig),
		})
	})
	oidcSrv = httptest.NewServer(oidcMux)
	t.Cleanup(oidcSrv.Close)

	var srv *httptest.Server
	var handler http.Handler
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)

	cfg := HTTPConfig{
		MCPPath:   "/mcp",
		Stateless: true,
		OAuth: oauthproxy.Config{
			PublicURL:              srv.URL,
			MCPPath:                "/mcp",
			Issuer:                 oidcSrv.URL,
			ClientID:               "cid",
			ClientSecret:           "csec",
			OwnerSubjects:          []string{"owner-1"},
			AllowedRedirectURIs:    oauthproxy.DefaultAllowedRedirectURIs,
			RequireConsentDisabled: true, // Consent flow is exercised in oauthproxy/proxy_test.go.
		},
	}
	proxy, err := oauthproxy.New(cfg.OAuth)
	if err != nil {
		t.Fatal(err)
	}
	handler = NewHTTPHandler(newServer("test"), proxy, cfg)

	// Verify /health and Host protection.
	hResp, err := http.Get(srv.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	_ = hResp.Body.Close()
	if hResp.StatusCode != http.StatusOK {
		t.Fatalf("/health status %d", hResp.StatusCode)
	}
	badHostReq, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL+"/health", nil)
	badHostReq.Host = "evil.example"
	badHostResp, err := http.DefaultClient.Do(badHostReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = badHostResp.Body.Close()
	if badHostResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for untrusted Host, got %d", badHostResp.StatusCode)
	}

	// Complete OAuth 2.1 DCR + PKCE flow to obtain a Bearer token.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	redirectURI := "http://127.0.0.1:45555/cb"
	regResp, err := noFollow.Post(srv.URL+"/register", "application/json", strings.NewReader(`{"redirect_uris":["`+redirectURI+`"],"token_endpoint_auth_method":"none"}`))
	if err != nil {
		t.Fatal(err)
	}
	var reg map[string]any
	_ = json.NewDecoder(regResp.Body).Decode(&reg)
	_ = regResp.Body.Close()
	clientID := reg["client_id"].(string)

	verifier := "http-mcp-pkce-verifier-0123456789-abcdef"
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	authURL := srv.URL + "/authorize?" + url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"resource":              {srv.URL + "/mcp"},
	}.Encode()
	r1, err := noFollow.Get(authURL)
	if err != nil {
		t.Fatal(err)
	}
	_ = r1.Body.Close()
	r2, err := noFollow.Get(r1.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r2.Body.Close()
	r3, err := noFollow.Get(r2.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = r3.Body.Close()
	cbURL, _ := url.Parse(r3.Header.Get("Location"))
	code := cbURL.Query().Get("code")

	tokResp, err := noFollow.PostForm(srv.URL+"/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code":          {code},
		"code_verifier": {verifier},
		"resource":      {srv.URL + "/mcp"},
	})
	if err != nil {
		t.Fatal(err)
	}
	var tok map[string]any
	_ = json.NewDecoder(tokResp.Body).Decode(&tok)
	_ = tokResp.Body.Close()
	accessToken := tok["access_token"].(string)

	// Connect an official MCP StreamableClientTransport with Bearer auth.
	ctx := context.Background()
	transport := &mcp.StreamableClientTransport{
		Endpoint: srv.URL + "/mcp",
		HTTPClient: &http.Client{
			Transport: bearerRoundTripper{token: accessToken, base: http.DefaultTransport},
		},
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-http-client"}, nil).Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("StreamableClientTransport connect: %v", err)
	}
	defer func() { _ = cs.Close() }()

	listed, err := cs.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("ListTools over HTTP: %v", err)
	}
	if len(listed.Tools) != len(tools)+8 {
		t.Fatalf("got %d tools over HTTP, want %d", len(listed.Tools), len(tools)+8)
	}

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "ui_harness_guide"})
	if err != nil {
		t.Fatalf("CallTool ui_harness_guide over HTTP: %v", err)
	}
	if res.IsError || text(res) != assets.Skill {
		t.Fatalf("unexpected ui_harness_guide result: %+v", res)
	}
}
