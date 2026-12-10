package oauthproxy

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"
)

type fakeOIDC struct {
	server       *httptest.Server
	rsaKey       *rsa.PrivateKey
	kid          string
	nextSub      string
	expectedID   string
	expectedSec  string
	lastAuthCode string
	lastNonce    string
}

func newFakeOIDC(t *testing.T, clientID, clientSecret, sub string) *fakeOIDC {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{
		rsaKey:      key,
		kid:         "test-rsa-1",
		nextSub:     sub,
		expectedID:  clientID,
		expectedSec: clientSecret,
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"issuer":                 f.server.URL,
			"authorization_endpoint": f.server.URL + "/authorize",
			"token_endpoint":         f.server.URL + "/token",
			"jwks_uri":               f.server.URL + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		eBytes := big.NewInt(int64(f.rsaKey.PublicKey.E)).Bytes()
		writeJSON(w, http.StatusOK, jwkSet{
			Keys: []jwk{{
				Kty: "RSA",
				Use: "sig",
				Alg: "RS256",
				Kid: f.kid,
				N:   base64.RawURLEncoding.EncodeToString(f.rsaKey.PublicKey.N.Bytes()),
				E:   base64.RawURLEncoding.EncodeToString(eBytes),
			}},
		})
	})
	mux.HandleFunc("GET /authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if q.Get("client_id") != f.expectedID {
			http.Error(w, "bad client_id", http.StatusBadRequest)
			return
		}
		f.lastAuthCode = "upstream-code-123"
		f.lastNonce = q.Get("nonce")
		u, err := url.Parse(q.Get("redirect_uri"))
		if err != nil {
			http.Error(w, "bad redirect_uri", http.StatusBadRequest)
			return
		}
		rq := u.Query()
		rq.Set("code", f.lastAuthCode)
		rq.Set("state", q.Get("state"))
		u.RawQuery = rq.Encode()
		http.Redirect(w, r, u.String(), http.StatusFound)
	})
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.PostFormValue("client_id") != f.expectedID || r.PostFormValue("client_secret") != f.expectedSec {
			http.Error(w, "bad credentials", http.StatusUnauthorized)
			return
		}
		if r.PostFormValue("code") != f.lastAuthCode {
			http.Error(w, "bad code", http.StatusBadRequest)
			return
		}
		now := time.Now().Unix()
		idToken := signRS256(t, f.rsaKey, f.kid, map[string]any{
			"iss":   f.server.URL,
			"sub":   f.nextSub,
			"aud":   f.expectedID,
			"iat":   now,
			"exp":   now + 300,
			"nonce": f.lastNonce,
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": "up-access",
			"id_token":     idToken,
			"token_type":   "Bearer",
		})
	})
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims any) string {
	t.Helper()
	hdr, _ := json.Marshal(jwtHeader{Alg: "RS256", Typ: "JWT", Kid: kid})
	pay, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, claims any) string {
	t.Helper()
	hdr, _ := json.Marshal(jwtHeader{Alg: "ES256", Typ: "JWT", Kid: kid})
	pay, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(hdr) + "." + base64.RawURLEncoding.EncodeToString(pay)
	sum := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestURLPatternMatching(t *testing.T) {
	cases := []struct {
		pattern string
		target  string
		want    bool
	}{
		{"http://127.0.0.1:*/*", "http://127.0.0.1:38997/callback", true},
		{"http://127.0.0.1:*/*", "http://127.0.0.1/callback", false},
		{"http://localhost:*/*", "http://localhost:8080/a/b", true},
		{"http://[::1]:*/*", "http://[::1]:9000/cb", true},
		{"https://chatgpt.com/connector/oauth/*", "https://chatgpt.com/connector/oauth/abc123", true},
		{"https://chatgpt.com/connector/oauth/*", "https://chatgpt.com.evil.com/connector/oauth/abc123", false},
		{"https://chatgpt.com/connector/oauth/*", "https://chatgpt.com/connector/oauth/../admin", false},
		{"https://chatgpt.com/connector/oauth/*", "https://user@chatgpt.com/connector/oauth/abc", false},
		{"https://oauth-redirect*.googleusercontent.com/*/*", "https://oauth-redirect-sandbox.googleusercontent.com/r/abc", true},
		{"https://oauth-redirect*.googleusercontent.com/*/*", "https://oauth-redirect.evil.com/r/abc", false},
	}
	for _, tc := range cases {
		if got := matchURLPattern(tc.pattern, tc.target); got != tc.want {
			t.Errorf("matchURLPattern(%q, %q) = %v, want %v", tc.pattern, tc.target, got, tc.want)
		}
	}
}

func TestFullDCRFlowConsentOwnerAndRefreshRotation(t *testing.T) {
	oidc := newFakeOIDC(t, "up-client", "up-secret", "owner-sub-42")
	stateDir := t.TempDir()

	var proxyServer *httptest.Server
	mux := http.NewServeMux()
	proxyServer = httptest.NewServer(mux)
	t.Cleanup(proxyServer.Close)

	cfg := Config{
		PublicURL:           proxyServer.URL,
		MCPPath:             "/mcp",
		Issuer:              oidc.server.URL,
		ClientID:            "up-client",
		ClientSecret:        "up-secret",
		OwnerSubjects:       []string{"owner-sub-42"},
		AllowedRedirectURIs: DefaultAllowedRedirectURIs,
		StateDir:            stateDir,
	}
	proxy, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	proxy.RegisterRoutes(mux)
	mux.Handle("/mcp", proxy.RequireAuth(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})))

	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. Unauthenticated /mcp returns 401 with WWW-Authenticate resource_metadata.
	resp, err := httpClient.Get(proxyServer.URL + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
		t.Fatalf("missing resource_metadata in WWW-Authenticate: %q", resp.Header.Get("WWW-Authenticate"))
	}

	// 2. Protected resource metadata at both root and /mcp well-known paths, and auth server metadata.
	for _, p := range []string{"/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"} {
		r, err := httpClient.Get(proxyServer.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		var pr map[string]any
		_ = json.NewDecoder(r.Body).Decode(&pr)
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || pr["resource"] != proxyServer.URL+"/mcp" {
			t.Fatalf("%s -> %d %v", p, r.StatusCode, pr)
		}
	}
	asResp, err := httpClient.Get(proxyServer.URL + "/.well-known/oauth-authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	var asMeta map[string]any
	_ = json.NewDecoder(asResp.Body).Decode(&asMeta)
	_ = asResp.Body.Close()
	if _, hasEmptyJWKS := asMeta["jwks_uri"]; hasEmptyJWKS {
		t.Fatalf("unexpected jwks_uri in auth server metadata: %v", asMeta)
	}

	// 3. Reject disallowed redirect URI in DCR.
	badRegBody := `{"redirect_uris":["https://evil.example/cb"],"token_endpoint_auth_method":"none"}`
	badReg, err := httpClient.Post(proxyServer.URL+"/register", "application/json", strings.NewReader(badRegBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = badReg.Body.Close()
	if badReg.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed redirect_uri, got %d", badReg.StatusCode)
	}

	// 4. Register public DCR client.
	redirectURI := "http://127.0.0.1:41234/callback"
	regPayload, _ := json.Marshal(map[string]any{
		"client_name":                "Test MCP Client",
		"redirect_uris":              []string{redirectURI},
		"token_endpoint_auth_method": "none",
	})
	regResp, err := httpClient.Post(proxyServer.URL+"/register", "application/json", bytes.NewReader(regPayload))
	if err != nil {
		t.Fatal(err)
	}
	var regDoc map[string]any
	_ = json.NewDecoder(regResp.Body).Decode(&regDoc)
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("register failed: %d %v", regResp.StatusCode, regDoc)
	}
	clientID := regDoc["client_id"].(string)

	// 5. Authorize -> consent -> upstream OIDC -> callback -> code.
	verifier := "test-pkce-verifier-with-sufficient-entropy-0123456789"
	authCode := runAuthorizeFlow(t, httpClient, proxyServer.URL, clientID, redirectURI, verifier)

	// 6. Wrong verifier fails, AND consumes code? Wait: wrong verifier should reject.
	// First test valid exchange:
	tokForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"redirect_uri":  {redirectURI},
		"code":          {authCode},
		"code_verifier": {verifier},
		"resource":      {proxyServer.URL + "/mcp"},
	}
	tokResp, err := httpClient.PostForm(proxyServer.URL+"/token", tokForm)
	if err != nil {
		t.Fatal(err)
	}
	var tokDoc map[string]any
	_ = json.NewDecoder(tokResp.Body).Decode(&tokDoc)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusOK {
		t.Fatalf("token exchange failed: %d %v", tokResp.StatusCode, tokDoc)
	}
	accessToken := tokDoc["access_token"].(string)
	refreshToken := tokDoc["refresh_token"].(string)

	// Replay of auth code must fail.
	replayResp, err := httpClient.PostForm(proxyServer.URL+"/token", tokForm)
	if err != nil {
		t.Fatal(err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on code replay, got %d", replayResp.StatusCode)
	}

	// 7. Authenticated request to /mcp succeeds.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, proxyServer.URL+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	authed, err := httpClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = authed.Body.Close()
	if authed.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with bearer token, got %d", authed.StatusCode)
	}

	// 8. Simulate server restart against the same StateDir: access token + refresh rotation persist!
	restarted, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := restarted.VerifyBearerToken(context.Background(), accessToken, req); err != nil {
		t.Fatalf("existing access token failed after restart: %v", err)
	}

	refForm := url.Values{
		"grant_type":    {"refresh_token"},
		"client_id":     {clientID},
		"refresh_token": {refreshToken},
	}
	rec := httptest.NewRecorder()
	refReq := httptest.NewRequest(http.MethodPost, proxyServer.URL+"/token", strings.NewReader(refForm.Encode()))
	refReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	restarted.handleToken(rec, refReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("refresh failed after restart: %d %s", rec.Code, rec.Body.String())
	}
	var refreshedDoc map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &refreshedDoc)
	if refreshedDoc["refresh_token"] == refreshToken {
		t.Fatal("refresh token did not rotate")
	}

	// Reusing the old refresh token must fail.
	rec2 := httptest.NewRecorder()
	refReq2 := httptest.NewRequest(http.MethodPost, proxyServer.URL+"/token", strings.NewReader(refForm.Encode()))
	refReq2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	restarted.handleToken(rec2, refReq2)
	if rec2.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on old refresh reuse, got %d", rec2.Code)
	}

	// 9. Non-owner subject is rejected during login.
	oidc.nextSub = "intruder-sub-99"
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid"},
		"state":                 {"st-intruder"},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
	}
	loc := runAuthorizeRedirect(t, httpClient, proxyServer.URL, q)
	u, _ := url.Parse(loc)
	if u.Query().Get("error") != "access_denied" {
		t.Fatalf("expected access_denied for non-owner, got %s", loc)
	}
}

func TestCIMDPrivateKeyJWTAndReplayProtection(t *testing.T) {
	oidc := newFakeOIDC(t, "up-client", "up-secret", "owner-sub-42")

	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	xb := make([]byte, 32)
	yb := make([]byte, 32)
	ecKey.PublicKey.X.FillBytes(xb)
	ecKey.PublicKey.Y.FillBytes(yb)

	var cimdServer *httptest.Server
	cimdMux := http.NewServeMux()
	cimdMux.HandleFunc("GET /oauth/chatgpt/client.json", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{
			"client_id":                  cimdServer.URL + "/oauth/chatgpt/client.json",
			"client_name":                "ChatGPT",
			"redirect_uris":              []string{"https://chatgpt.com/connector/oauth/test123"},
			"token_endpoint_auth_method": "private_key_jwt",
			"jwks_uri":                   cimdServer.URL + "/jwks.json",
		})
	})
	cimdMux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, jwkSet{
			Keys: []jwk{{
				Kty: "EC",
				Use: "sig",
				Alg: "ES256",
				Kid: "chatgpt-ec-1",
				Crv: "P-256",
				X:   base64.RawURLEncoding.EncodeToString(xb),
				Y:   base64.RawURLEncoding.EncodeToString(yb),
			}},
		})
	})
	cimdServer = httptest.NewServer(cimdMux)
	t.Cleanup(cimdServer.Close)

	var proxyServer *httptest.Server
	mux := http.NewServeMux()
	proxyServer = httptest.NewServer(mux)
	t.Cleanup(proxyServer.Close)

	clientID := cimdServer.URL + "/oauth/chatgpt/client.json"
	redirectURI := "https://chatgpt.com/connector/oauth/test123"

	proxy, err := New(Config{
		PublicURL:                proxyServer.URL,
		MCPPath:                  "/mcp",
		Issuer:                   oidc.server.URL,
		ClientID:                 "up-client",
		ClientSecret:             "up-secret",
		OwnerSubjects:            []string{"owner-sub-42"},
		AllowedRedirectURIs:      []string{"https://chatgpt.com/connector/oauth/*"},
		AllowedCIMDURLs:          []string{cimdServer.URL + "/oauth/*/client.json"},
		CIMDClient:               cimdServer.Client(),
		AllowInsecureHTTPForTest: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	proxy.RegisterRoutes(mux)

	jar, _ := cookiejar.New(nil)
	httpClient := &http.Client{
		Jar: jar,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// Disallowed CIMD URL must be rejected.
	badAuth, err := httpClient.Get(proxyServer.URL + "/authorize?response_type=code&client_id=" +
		url.QueryEscape("https://evil.example/client.json") + "&redirect_uri=" + url.QueryEscape(redirectURI))
	if err != nil {
		t.Fatal(err)
	}
	_ = badAuth.Body.Close()
	if badAuth.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for non-allowlisted CIMD URL, got %d", badAuth.StatusCode)
	}

	verifier := "cimd-pkce-verifier-0123456789-abcdefghijklmnopqrstuvwxyz"
	code := runAuthorizeFlow(t, httpClient, proxyServer.URL, clientID, redirectURI, verifier)

	now := time.Now().Unix()
	assertion := signES256(t, ecKey, "chatgpt-ec-1", map[string]any{
		"iss": clientID,
		"sub": clientID,
		"aud": proxyServer.URL + "/token",
		"iat": now,
		"exp": now + 120,
		"jti": "unique-jti-1",
	})
	form := url.Values{
		"grant_type":            {"authorization_code"},
		"client_id":             {clientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
		"redirect_uri":          {redirectURI},
		"code":                  {code},
		"code_verifier":         {verifier},
	}
	resp, err := httpClient.PostForm(proxyServer.URL+"/token", form)
	if err != nil {
		t.Fatal(err)
	}
	var tok map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&tok)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || tok["access_token"] == "" {
		t.Fatalf("CIMD private_key_jwt token exchange failed: %d %v", resp.StatusCode, tok)
	}

	// Reusing the same client_assertion jti on refresh must be rejected.
	refForm := url.Values{
		"grant_type":            {"refresh_token"},
		"client_id":             {clientID},
		"client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"},
		"client_assertion":      {assertion},
		"refresh_token":         {tok["refresh_token"].(string)},
	}
	replay, err := httpClient.PostForm(proxyServer.URL+"/token", refForm)
	if err != nil {
		t.Fatal(err)
	}
	_ = replay.Body.Close()
	if replay.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on jti replay, got %d", replay.StatusCode)
	}
}

func runAuthorizeFlow(t *testing.T, client *http.Client, origin, clientID, redirectURI, verifier string) string {
	t.Helper()
	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {clientID},
		"redirect_uri":          {redirectURI},
		"scope":                 {"openid"},
		"state":                 {"client-state-1"},
		"resource":              {origin + "/mcp"},
		"code_challenge":        {pkceS256(verifier)},
		"code_challenge_method": {"S256"},
	}
	loc := runAuthorizeRedirect(t, client, origin, q)
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	if u.Query().Get("state") != "client-state-1" || u.Query().Get("iss") != origin {
		t.Fatalf("unexpected callback URL: %s", loc)
	}
	code := u.Query().Get("code")
	if code == "" {
		t.Fatalf("callback missing code: %s", loc)
	}
	return code
}

func runAuthorizeRedirect(t *testing.T, client *http.Client, origin string, q url.Values) string {
	t.Helper()
	resp, err := client.Get(origin + "/authorize?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("/authorize status %d", resp.StatusCode)
	}
	consentURL := resp.Header.Get("Location")
	if !strings.HasPrefix(consentURL, origin+"/consent?") {
		t.Fatalf("expected consent redirect, got %q", consentURL)
	}

	cResp, err := client.Get(consentURL)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(cResp.Body)
	_ = cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("/consent GET status %d", cResp.StatusCode)
	}
	if strings.Contains(cResp.Header.Get("Content-Security-Policy"), "form-action") {
		t.Fatalf("consent CSP must not set form-action (breaks cross-origin OAuth redirects in Chromium): %q", cResp.Header.Get("Content-Security-Policy"))
	}
	txnID := extractInput(t, buf.String(), "txn_id")
	csrf := extractInput(t, buf.String(), "csrf_token")

	form := url.Values{"txn_id": {txnID}, "csrf_token": {csrf}, "action": {"approve"}}
	postReq, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, origin+"/consent", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", origin)
	postReq.Header.Set("Referer", consentURL)
	pResp, err := client.Do(postReq)
	if err != nil {
		t.Fatal(err)
	}
	_ = pResp.Body.Close()
	if pResp.StatusCode != http.StatusFound {
		t.Fatalf("/consent POST status %d", pResp.StatusCode)
	}

	// Follow upstream OIDC /authorize redirect.
	upResp, err := client.Get(pResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusFound {
		t.Fatalf("upstream authorize status %d", upResp.StatusCode)
	}

	// Follow /auth/callback redirect.
	cbResp, err := client.Get(upResp.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	_ = cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusFound {
		t.Fatalf("callback status %d", cbResp.StatusCode)
	}
	return cbResp.Header.Get("Location")
}

func extractInput(t *testing.T, htmlBody, name string) string {
	t.Helper()
	re := regexp.MustCompile(`name="` + regexp.QuoteMeta(name) + `" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("input %q not found in consent HTML", name)
	}
	return m[1]
}
