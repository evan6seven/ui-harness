package oauthproxy

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

const (
	oidcDiscoveryTTL = 10 * time.Minute
	txnTTL           = 10 * time.Minute
	authCodeTTL      = 60 * time.Second
	csrfCookieName   = "uih_oauth_csrf"
	maxJSONBodyBytes = 64 * 1024
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type authTxn struct {
	ID            string
	ClientID      string
	ClientName    string
	RedirectURI   string
	ClientState   string
	Scope         string
	Resource      string
	CodeChallenge string
	CSRFToken     string
	UpstreamState string
	UpstreamNonce string
	UpstreamVerif string
	ExpiresAt     time.Time
}

type authCode struct {
	Code          string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	Resource      string
	Scope         string
	Subject       string
	ExpiresAt     time.Time
}

// Proxy implements OAuth 2.1 authorization server endpoints backed by an
// upstream OIDC provider (such as Tailscale tsidp).
type Proxy struct {
	cfg   Config
	store *store
	cimd  *cimdResolver
	jwks  *jwksCache

	oidcMu      sync.Mutex
	oidcMeta    *oidcDiscovery
	oidcFetched time.Time

	ephemeralMu sync.Mutex
	txns        map[string]*authTxn // txn_id -> txn
	upStates    map[string]string   // upstream state -> txn_id
	codes       map[string]authCode // downstream code -> authCode
	seenJTIs    map[string]int64    // private_key_jwt jti -> exp unix
}

// New creates a new OAuth 2.1 OIDC proxy.
func New(cfg Config) (*Proxy, error) {
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	st, err := newStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	return &Proxy{
		cfg:      cfg,
		store:    st,
		cimd:     newCIMDResolver(cfg.CIMDClient, cfg.AllowedCIMDURLs, cfg.AllowInsecureHTTPForTest),
		jwks:     newJWKSCache(),
		txns:     map[string]*authTxn{},
		upStates: map[string]string{},
		codes:    map[string]authCode{},
		seenJTIs: map[string]int64{},
	}, nil
}

// RegisterRoutes mounts the OAuth 2.1 discovery, registration, authorization,
// consent, upstream callback, token, and revocation routes on mux.
func (p *Proxy) RegisterRoutes(mux *http.ServeMux) {
	prm := auth.ProtectedResourceMetadataHandler(&oauthex.ProtectedResourceMetadata{
		Resource:               p.cfg.ResourceURL(),
		AuthorizationServers:   []string{p.cfg.PublicURL},
		ScopesSupported:        append([]string(nil), p.cfg.Scopes...),
		BearerMethodsSupported: []string{"header"},
	})
	mux.Handle("GET /.well-known/oauth-protected-resource", prm)
	mux.Handle("GET /.well-known/oauth-protected-resource"+p.cfg.MCPPath, prm)

	mux.HandleFunc("GET /.well-known/oauth-authorization-server", p.handleAuthServerMetadata)
	mux.HandleFunc("GET /.well-known/openid-configuration", p.handleAuthServerMetadata)
	mux.HandleFunc("POST /register", p.handleRegister)
	mux.HandleFunc("GET /authorize", p.handleAuthorize)
	mux.HandleFunc("GET /consent", p.handleConsentGet)
	mux.HandleFunc("POST /consent", p.handleConsentPost)
	mux.HandleFunc("GET /auth/callback", p.handleUpstreamCallback)
	mux.HandleFunc("POST /token", p.handleToken)
	mux.HandleFunc("POST /revoke", p.handleRevoke)
}

// RequireAuth wraps next with Bearer token authentication and RFC 9728
// WWW-Authenticate discovery challenges.
func (p *Proxy) RequireAuth(next http.Handler) http.Handler {
	mw := auth.RequireBearerToken(p.VerifyBearerToken, &auth.RequireBearerTokenOptions{
		ResourceMetadataURL: p.cfg.PublicURL + "/.well-known/oauth-protected-resource" + p.cfg.MCPPath,
		Scopes:              append([]string(nil), p.cfg.Scopes...),
	})
	return mw(next)
}

// VerifyBearerToken validates a downstream HS256 JWT minted by this proxy.
func (p *Proxy) VerifyBearerToken(_ context.Context, token string, _ *http.Request) (*auth.TokenInfo, error) {
	var claims accessClaims
	if err := verifyHS256(p.cfg.SigningKey, token, &claims); err != nil {
		return nil, fmt.Errorf("%w: %v", auth.ErrInvalidToken, err)
	}
	now := time.Now().Unix()
	if claims.Iss != p.cfg.PublicURL {
		return nil, fmt.Errorf("%w: issuer mismatch", auth.ErrInvalidToken)
	}
	if claims.Aud != p.cfg.ResourceURL() {
		return nil, fmt.Errorf("%w: audience mismatch", auth.ErrInvalidToken)
	}
	if claims.Exp <= now {
		return nil, fmt.Errorf("%w: token expired", auth.ErrInvalidToken)
	}
	if claims.Sub == "" {
		return nil, fmt.Errorf("%w: missing subject", auth.ErrInvalidToken)
	}
	if !p.isAllowedSubject(claims.Sub) {
		return nil, fmt.Errorf("%w: subject not authorized", auth.ErrInvalidToken)
	}
	var scopes []string
	if claims.Scope != "" {
		scopes = strings.Fields(claims.Scope)
	}
	return &auth.TokenInfo{
		Scopes:     scopes,
		Expiration: time.Unix(claims.Exp, 0),
		UserID:     claims.Sub,
		Extra: map[string]any{
			"client_id": claims.ClientID,
			"jti":       claims.JTI,
		},
	}, nil
}

func (p *Proxy) isAllowedSubject(sub string) bool {
	if len(p.cfg.OwnerSubjects) == 0 {
		return true
	}
	return slices.Contains(p.cfg.OwnerSubjects, sub)
}

func (p *Proxy) handleAuthServerMetadata(w http.ResponseWriter, _ *http.Request) {
	meta := map[string]any{
		"issuer":                                           p.cfg.PublicURL,
		"authorization_endpoint":                           p.cfg.PublicURL + "/authorize",
		"token_endpoint":                                   p.cfg.PublicURL + "/token",
		"registration_endpoint":                            p.cfg.PublicURL + "/register",
		"revocation_endpoint":                              p.cfg.PublicURL + "/revoke",
		"scopes_supported":                                 append([]string(nil), p.cfg.Scopes...),
		"response_types_supported":                         []string{"code"},
		"grant_types_supported":                            []string{"authorization_code", "refresh_token"},
		"token_endpoint_auth_methods_supported":            []string{"none", "private_key_jwt", "client_secret_post", "client_secret_basic"},
		"token_endpoint_auth_signing_alg_values_supported": []string{"RS256", "ES256", "EdDSA"},
		"code_challenge_methods_supported":                 []string{"S256"},
		"client_id_metadata_document_supported":            p.cimd.enabled(),
		"authorization_response_iss_parameter_supported":   true,
	}
	writeJSON(w, http.StatusOK, meta)
}

func (p *Proxy) handleRegister(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(io.LimitReader(r.Body, maxJSONBodyBytes+1))
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "failed to read request body")
		return
	}
	if len(body) > maxJSONBodyBytes {
		writeOAuthError(w, http.StatusRequestEntityTooLarge, "invalid_client_metadata", "request body too large")
		return
	}
	var req struct {
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		Scope                   string   `json:"scope"`
	}
	if err := json.Unmarshal(body, &req); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "invalid JSON")
		return
	}
	if len(req.RedirectURIs) == 0 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", "redirect_uris is required")
		return
	}
	for _, uri := range req.RedirectURIs {
		if !matchesAnyURLPattern(p.cfg.AllowedRedirectURIs, uri) {
			writeOAuthError(w, http.StatusBadRequest, "invalid_redirect_uri", fmt.Sprintf("redirect_uri %q is not allowed", uri))
			return
		}
	}
	authMethod := req.TokenEndpointAuthMethod
	if authMethod == "" {
		authMethod = "none"
	}
	switch authMethod {
	case "none", "client_secret_post", "client_secret_basic":
	default:
		writeOAuthError(w, http.StatusBadRequest, "invalid_client_metadata", "unsupported token_endpoint_auth_method")
		return
	}
	grantTypes := req.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"authorization_code", "refresh_token"}
	}
	responseTypes := req.ResponseTypes
	if len(responseTypes) == 0 {
		responseTypes = []string{"code"}
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = strings.Join(p.cfg.Scopes, " ")
	}
	clientID, err := randomToken(18)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate client_id")
		return
	}
	var clientSecret, secretHash string
	if authMethod != "none" {
		clientSecret, err = randomToken(32)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to generate client_secret")
			return
		}
		secretHash = hashSecret(clientSecret)
	}
	now := time.Now().Unix()
	client := RegisteredClient{
		ClientID:                clientID,
		ClientSecretHash:        secretHash,
		ClientName:              strings.TrimSpace(req.ClientName),
		RedirectURIs:            req.RedirectURIs,
		TokenEndpointAuthMethod: authMethod,
		GrantTypes:              grantTypes,
		ResponseTypes:           responseTypes,
		Scope:                   scope,
		CreatedAt:               now,
	}
	if err := p.store.saveClient(client); err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to store client")
		return
	}
	resp := map[string]any{
		"client_id":                  client.ClientID,
		"client_id_issued_at":        now,
		"client_name":                client.ClientName,
		"redirect_uris":              client.RedirectURIs,
		"token_endpoint_auth_method": client.TokenEndpointAuthMethod,
		"grant_types":                client.GrantTypes,
		"response_types":             client.ResponseTypes,
		"scope":                      client.Scope,
	}
	if clientSecret != "" {
		resp["client_secret"] = clientSecret
		resp["client_secret_expires_at"] = 0
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (p *Proxy) resolveClient(ctx context.Context, clientID string) (RegisteredClient, error) {
	if c, ok := p.store.getClient(clientID); ok {
		return c, nil
	}
	if p.cimd.isCIMDURL(clientID) {
		return p.cimd.resolve(ctx, clientID)
	}
	return RegisteredClient{}, errors.New("unknown client_id")
}

func (p *Proxy) handleAuthorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	clientID := q.Get("client_id")
	redirectURI := q.Get("redirect_uri")
	if clientID == "" || redirectURI == "" {
		http.Error(w, "client_id and redirect_uri are required", http.StatusBadRequest)
		return
	}
	client, err := p.resolveClient(r.Context(), clientID)
	if err != nil {
		http.Error(w, "invalid client_id: "+err.Error(), http.StatusBadRequest)
		return
	}
	if !slices.Contains(client.RedirectURIs, redirectURI) || !matchesAnyURLPattern(p.cfg.AllowedRedirectURIs, redirectURI) {
		http.Error(w, "redirect_uri is not registered or not allowed", http.StatusBadRequest)
		return
	}

	state := q.Get("state")
	if q.Get("response_type") != "code" {
		p.redirectError(w, r, redirectURI, state, "unsupported_response_type", "only response_type=code is supported")
		return
	}
	codeChallenge := q.Get("code_challenge")
	if codeChallenge == "" || q.Get("code_challenge_method") != "S256" {
		p.redirectError(w, r, redirectURI, state, "invalid_request", "PKCE S256 code_challenge is required")
		return
	}
	resource, err := p.normalizeResource(q.Get("resource"))
	if err != nil {
		p.redirectError(w, r, redirectURI, state, "invalid_target", err.Error())
		return
	}
	scope := strings.TrimSpace(q.Get("scope"))
	if scope == "" {
		scope = strings.Join(p.cfg.Scopes, " ")
	}

	txnID, err := randomToken(24)
	if err != nil {
		p.redirectError(w, r, redirectURI, state, "server_error", "failed to create transaction")
		return
	}
	csrfToken, err := randomToken(24)
	if err != nil {
		p.redirectError(w, r, redirectURI, state, "server_error", "failed to create csrf token")
		return
	}
	txn := &authTxn{
		ID:            txnID,
		ClientID:      client.ClientID,
		ClientName:    client.ClientName,
		RedirectURI:   redirectURI,
		ClientState:   state,
		Scope:         scope,
		Resource:      resource,
		CodeChallenge: codeChallenge,
		CSRFToken:     csrfToken,
		ExpiresAt:     time.Now().Add(txnTTL),
	}

	p.ephemeralMu.Lock()
	p.pruneEphemeralLocked(time.Now())
	p.txns[txnID] = txn
	p.ephemeralMu.Unlock()

	if p.cfg.RequireConsentDisabled {
		p.startUpstreamAuth(w, r, txn)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    csrfToken,
		Path:     "/consent",
		MaxAge:   int(txnTTL.Seconds()),
		HttpOnly: true,
		Secure:   strings.HasPrefix(p.cfg.PublicURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, p.cfg.PublicURL+"/consent?txn_id="+url.QueryEscape(txnID), http.StatusFound)
}

var consentTmpl = template.Must(template.New("consent").Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize UI Harness MCP</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; background: #0f1115; color: #eceff4; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 16px; }
  .card { background: #181c24; border: 1px solid #2b3240; border-radius: 12px; max-width: 480px; width: 100%; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,0.4); }
  h1 { font-size: 1.25rem; margin: 0 0 8px; }
  p { color: #b8c0cc; line-height: 1.5; margin: 0 0 16px; }
  dl { background: #11141a; border: 1px solid #262c38; border-radius: 8px; padding: 12px; margin: 0 0 20px; font-size: 0.9rem; }
  dt { color: #8c96a6; font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; margin-top: 8px; }
  dt:first-child { margin-top: 0; }
  dd { margin: 2px 0 0; word-break: break-all; color: #e5e9f0; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85rem; }
  .actions { display: flex; gap: 12px; }
  button { flex: 1; padding: 10px 16px; border-radius: 8px; border: none; font-size: 0.95rem; font-weight: 600; cursor: pointer; }
  .approve { background: #3b82f6; color: #fff; }
  .deny { background: #2b3240; color: #d8dee9; }
</style>
</head>
<body>
<div class="card">
  <h1>Authorize UI Harness MCP</h1>
  <p>A client is requesting access to control Chrome and native macOS apps on this machine via UI Harness. Approving will continue sign-in through your identity provider.</p>
  <dl>
    <dt>Client</dt><dd>{{if .ClientName}}{{.ClientName}} ({{.ClientID}}){{else}}{{.ClientID}}{{end}}</dd>
    <dt>Redirect URI</dt><dd>{{.RedirectURI}}</dd>
    <dt>Scope</dt><dd>{{.Scope}}</dd>
    <dt>Resource</dt><dd>{{.Resource}}</dd>
  </dl>
  <form method="POST" action="/consent">
    <input type="hidden" name="txn_id" value="{{.ID}}">
    <input type="hidden" name="csrf_token" value="{{.CSRFToken}}">
    <div class="actions">
      <button class="deny" type="submit" name="action" value="deny">Deny</button>
      <button class="approve" type="submit" name="action" value="approve">Approve</button>
    </div>
  </form>
</div>
</body>
</html>
`))

func setConsentHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	// Omit form-action: Chromium enforces form-action on 302 redirect targets
	// of form submissions, which blocks redirecting to the upstream OIDC
	// provider (on approve) or the OAuth client redirect_uri (on deny).
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'")
}

func (p *Proxy) handleConsentGet(w http.ResponseWriter, r *http.Request) {
	setConsentHeaders(w)
	txnID := r.URL.Query().Get("txn_id")
	if txnID == "" {
		http.Error(w, "missing txn_id", http.StatusBadRequest)
		return
	}
	p.ephemeralMu.Lock()
	p.pruneEphemeralLocked(time.Now())
	txn, ok := p.txns[txnID]
	p.ephemeralMu.Unlock()
	if !ok {
		http.Error(w, "authorization request expired or unknown", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = consentTmpl.Execute(w, txn)
}

func (p *Proxy) handleConsentPost(w http.ResponseWriter, r *http.Request) {
	setConsentHeaders(w)
	if !p.sameOriginHeader(r) {
		http.Error(w, "invalid origin", http.StatusForbidden)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "invalid form body", http.StatusBadRequest)
		return
	}
	txnID := r.PostFormValue("txn_id")
	csrfToken := r.PostFormValue("csrf_token")
	action := r.PostFormValue("action")

	p.ephemeralMu.Lock()
	p.pruneEphemeralLocked(time.Now())
	txn, ok := p.txns[txnID]
	if ok && txn.UpstreamState != "" {
		ok = false // already submitted
	}
	p.ephemeralMu.Unlock()
	if !ok {
		http.Error(w, "authorization request expired or unknown", http.StatusBadRequest)
		return
	}
	if subtle.ConstantTimeCompare([]byte(csrfToken), []byte(txn.CSRFToken)) != 1 {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	cookie, err := r.Cookie(csrfCookieName)
	if err != nil || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(txn.CSRFToken)) != 1 {
		http.Error(w, "missing or invalid csrf cookie", http.StatusForbidden)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     csrfCookieName,
		Value:    "",
		Path:     "/consent",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   strings.HasPrefix(p.cfg.PublicURL, "https://"),
		SameSite: http.SameSiteLaxMode,
	})

	if action != "approve" {
		p.ephemeralMu.Lock()
		delete(p.txns, txnID)
		p.ephemeralMu.Unlock()
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "access_denied", "user denied authorization")
		return
	}
	p.startUpstreamAuth(w, r, txn)
}

func (p *Proxy) sameOriginHeader(r *http.Request) bool {
	if origin := r.Header.Get("Origin"); origin != "" {
		return strings.EqualFold(strings.TrimRight(origin, "/"), p.cfg.PublicURL)
	}
	if ref := r.Header.Get("Referer"); ref != "" {
		u, err := url.Parse(ref)
		if err != nil {
			return false
		}
		return strings.EqualFold(u.Scheme+"://"+u.Host, p.cfg.PublicURL)
	}
	return false
}

func (p *Proxy) startUpstreamAuth(w http.ResponseWriter, r *http.Request, txn *authTxn) {
	disc, err := p.discoverOIDC(r.Context())
	if err != nil {
		p.deleteTxn(txn.ID)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "upstream OIDC discovery failed")
		return
	}
	upState, err := randomToken(24)
	if err != nil {
		p.deleteTxn(txn.ID)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "failed to generate state")
		return
	}
	nonce, err := randomToken(24)
	if err != nil {
		p.deleteTxn(txn.ID)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "failed to generate nonce")
		return
	}
	verif, err := randomToken(32)
	if err != nil {
		p.deleteTxn(txn.ID)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "failed to generate verifier")
		return
	}

	p.ephemeralMu.Lock()
	txn.UpstreamState = upState
	txn.UpstreamNonce = nonce
	txn.UpstreamVerif = verif
	p.upStates[upState] = txn.ID
	p.ephemeralMu.Unlock()

	authURL, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		p.deleteTxn(txn.ID)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "invalid upstream authorization_endpoint")
		return
	}
	uq := authURL.Query()
	uq.Set("response_type", "code")
	uq.Set("client_id", p.cfg.ClientID)
	uq.Set("redirect_uri", p.cfg.PublicURL+"/auth/callback")
	uq.Set("scope", strings.Join(p.cfg.Scopes, " "))
	uq.Set("state", upState)
	uq.Set("nonce", nonce)
	uq.Set("code_challenge", pkceS256(verif))
	uq.Set("code_challenge_method", "S256")
	authURL.RawQuery = uq.Encode()

	http.Redirect(w, r, authURL.String(), http.StatusFound)
}

func (p *Proxy) handleUpstreamCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	upState := q.Get("state")
	if upState == "" {
		http.Error(w, "missing state", http.StatusBadRequest)
		return
	}
	p.ephemeralMu.Lock()
	p.pruneEphemeralLocked(time.Now())
	txnID, ok := p.upStates[upState]
	var txn *authTxn
	if ok {
		txn = p.txns[txnID]
		delete(p.upStates, upState)
		delete(p.txns, txnID)
	}
	p.ephemeralMu.Unlock()
	if txn == nil {
		http.Error(w, "unknown or expired authorization state", http.StatusBadRequest)
		return
	}

	if upErr := q.Get("error"); upErr != "" {
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "access_denied", "upstream identity provider returned: "+upErr)
		return
	}
	code := q.Get("code")
	if code == "" {
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "upstream callback missing code")
		return
	}

	sub, err := p.exchangeAndVerifyUpstream(r.Context(), code, txn.UpstreamVerif, txn.UpstreamNonce)
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "ui-harness oauthproxy: upstream login rejected:", err)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "access_denied", "identity verification failed")
		return
	}
	if !p.isAllowedSubject(sub) {
		_, _ = fmt.Fprintf(os.Stderr, "ui-harness oauthproxy: rejected non-owner subject %q\n", sub)
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "access_denied", "account is not authorized for this server")
		return
	}

	downCode, err := randomToken(32)
	if err != nil {
		p.redirectError(w, r, txn.RedirectURI, txn.ClientState, "server_error", "failed to issue authorization code")
		return
	}
	p.ephemeralMu.Lock()
	p.codes[downCode] = authCode{
		Code:          downCode,
		ClientID:      txn.ClientID,
		RedirectURI:   txn.RedirectURI,
		CodeChallenge: txn.CodeChallenge,
		Resource:      txn.Resource,
		Scope:         txn.Scope,
		Subject:       sub,
		ExpiresAt:     time.Now().Add(authCodeTTL),
	}
	p.ephemeralMu.Unlock()

	target, err := url.Parse(txn.RedirectURI)
	if err != nil {
		http.Error(w, "invalid redirect_uri", http.StatusInternalServerError)
		return
	}
	tq := target.Query()
	tq.Set("code", downCode)
	if txn.ClientState != "" {
		tq.Set("state", txn.ClientState)
	}
	tq.Set("iss", p.cfg.PublicURL)
	target.RawQuery = tq.Encode()
	http.Redirect(w, r, target.String(), http.StatusFound)
}

func (p *Proxy) exchangeAndVerifyUpstream(ctx context.Context, code, codeVerifier, expectedNonce string) (string, error) {
	disc, err := p.discoverOIDC(ctx)
	if err != nil {
		return "", err
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {p.cfg.PublicURL + "/auth/callback"},
		"code_verifier": {codeVerifier},
	}
	if p.cfg.UpstreamTokenAuthMethod == "client_secret_post" {
		form.Set("client_id", p.cfg.ClientID)
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("build upstream token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if p.cfg.UpstreamTokenAuthMethod == "client_secret_basic" {
		req.SetBasicAuth(p.cfg.ClientID, p.cfg.ClientSecret)
	}
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("upstream token exchange: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBodyBytes+1))
	if err != nil {
		return "", fmt.Errorf("read upstream token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("upstream token endpoint returned HTTP %d", resp.StatusCode)
	}
	var tokenResp struct {
		IDToken     string `json:"id_token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(body, &tokenResp); err != nil {
		return "", fmt.Errorf("parse upstream token response: %w", err)
	}
	if tokenResp.IDToken == "" {
		return "", errors.New("upstream token response missing id_token")
	}

	claims, err := p.jwks.verifyJWT(ctx, p.cfg.HTTPClient, disc.JWKSURI, tokenResp.IDToken)
	if err != nil {
		return "", fmt.Errorf("verify id_token: %w", err)
	}
	now := time.Now().Unix()
	if strings.TrimRight(claims.Iss, "/") != strings.TrimRight(disc.Issuer, "/") {
		return "", fmt.Errorf("id_token issuer %q does not match %q", claims.Iss, disc.Issuer)
	}
	if !claims.Aud.contains(p.cfg.ClientID) {
		return "", errors.New("id_token audience does not contain client_id")
	}
	if claims.Exp <= now-int64(jwtClockSkew.Seconds()) {
		return "", errors.New("id_token expired")
	}
	if claims.Nbf != 0 && claims.Nbf > now+int64(jwtClockSkew.Seconds()) {
		return "", errors.New("id_token not yet valid")
	}
	if claims.Nonce != "" && subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(expectedNonce)) != 1 {
		return "", errors.New("id_token nonce mismatch")
	}
	if claims.Sub == "" {
		return "", errors.New("id_token missing sub claim")
	}
	return claims.Sub, nil
}

func (p *Proxy) handleToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := r.ParseForm(); err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid form body")
		return
	}

	client, err := p.authenticateTokenClient(r)
	if err != nil {
		writeOAuthError(w, http.StatusUnauthorized, "invalid_client", err.Error())
		return
	}

	switch r.PostFormValue("grant_type") {
	case "authorization_code":
		p.handleAuthCodeGrant(w, r, client)
	case "refresh_token":
		p.handleRefreshGrant(w, r, client)
	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "supported grants: authorization_code, refresh_token")
	}
}

func (p *Proxy) authenticateTokenClient(r *http.Request) (RegisteredClient, error) {
	basicID, basicSecret, hasBasic := r.BasicAuth()
	formID := r.PostFormValue("client_id")
	formSecret := r.PostFormValue("client_secret")
	assertionType := r.PostFormValue("client_assertion_type")
	assertion := r.PostFormValue("client_assertion")

	clientID := formID
	if clientID == "" && hasBasic {
		clientID = basicID
	}
	if clientID == "" && assertion != "" {
		// Extract sub/iss from unverified JWT payload so we can locate the client
		// and verify the signature against its JWKS.
		_, _, payload, _, err := parseUnverifiedJWT(assertion)
		if err != nil {
			return RegisteredClient{}, errors.New("invalid client_assertion")
		}
		var peek standardJWTClaims
		if err := json.Unmarshal(payload, &peek); err != nil || peek.Sub == "" {
			return RegisteredClient{}, errors.New("client_assertion missing sub")
		}
		clientID = peek.Sub
	}
	if clientID == "" {
		return RegisteredClient{}, errors.New("client_id is required")
	}
	if hasBasic && formID != "" && basicID != formID {
		return RegisteredClient{}, errors.New("conflicting client_id in Authorization header and body")
	}

	client, err := p.resolveClient(r.Context(), clientID)
	if err != nil {
		return RegisteredClient{}, errors.New("unknown client")
	}

	switch client.TokenEndpointAuthMethod {
	case "none":
		return client, nil
	case "client_secret_basic":
		if !hasBasic || subtle.ConstantTimeCompare([]byte(hashSecret(basicSecret)), []byte(client.ClientSecretHash)) != 1 {
			return RegisteredClient{}, errors.New("invalid client credentials")
		}
		return client, nil
	case "client_secret_post":
		secret := formSecret
		if secret == "" && hasBasic {
			secret = basicSecret
		}
		if secret == "" || subtle.ConstantTimeCompare([]byte(hashSecret(secret)), []byte(client.ClientSecretHash)) != 1 {
			return RegisteredClient{}, errors.New("invalid client credentials")
		}
		return client, nil
	case "private_key_jwt":
		if assertionType != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || assertion == "" {
			return RegisteredClient{}, errors.New("private_key_jwt client_assertion is required")
		}
		if err := p.verifyClientAssertion(r.Context(), client, assertion); err != nil {
			return RegisteredClient{}, err
		}
		return client, nil
	default:
		return RegisteredClient{}, errors.New("unsupported client authentication method")
	}
}

func (p *Proxy) verifyClientAssertion(ctx context.Context, client RegisteredClient, assertion string) error {
	var (
		claims standardJWTClaims
		err    error
	)
	if client.JWKS != nil && len(client.JWKS.Keys) > 0 {
		claims, err = verifyJWTWithKeys(assertion, client.JWKS.Keys)
	} else if client.JWKSURI != "" {
		claims, err = p.jwks.verifyJWT(ctx, p.cimd.client, client.JWKSURI, assertion)
	} else {
		return errors.New("client has no JWKS configured")
	}
	if err != nil {
		return fmt.Errorf("client_assertion verification failed: %w", err)
	}
	now := time.Now().Unix()
	if claims.Iss != client.ClientID || claims.Sub != client.ClientID {
		return errors.New("client_assertion iss/sub mismatch")
	}
	tokenURL := p.cfg.PublicURL + "/token"
	if !claims.Aud.contains(tokenURL) && !claims.Aud.contains(p.cfg.PublicURL) {
		return errors.New("client_assertion aud mismatch")
	}
	if claims.Exp <= now-int64(jwtClockSkew.Seconds()) {
		return errors.New("client_assertion expired")
	}
	if claims.Exp > now+int64((15*time.Minute).Seconds()) {
		return errors.New("client_assertion lifetime too long")
	}
	if claims.Nbf != 0 && claims.Nbf > now+int64(jwtClockSkew.Seconds()) {
		return errors.New("client_assertion not yet valid")
	}
	if claims.JTI != "" {
		p.ephemeralMu.Lock()
		p.pruneEphemeralLocked(time.Now())
		key := client.ClientID + "\x00" + claims.JTI
		if _, seen := p.seenJTIs[key]; seen {
			p.ephemeralMu.Unlock()
			return errors.New("client_assertion jti replay detected")
		}
		p.seenJTIs[key] = claims.Exp
		p.ephemeralMu.Unlock()
	}
	return nil
}

func (p *Proxy) handleAuthCodeGrant(w http.ResponseWriter, r *http.Request, client RegisteredClient) {
	rawCode := r.PostFormValue("code")
	redirectURI := r.PostFormValue("redirect_uri")
	verifier := r.PostFormValue("code_verifier")
	if rawCode == "" || redirectURI == "" || verifier == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "code, redirect_uri, and code_verifier are required")
		return
	}

	p.ephemeralMu.Lock()
	p.pruneEphemeralLocked(time.Now())
	codeRec, ok := p.codes[rawCode]
	if ok {
		delete(p.codes, rawCode) // single-use
	}
	p.ephemeralMu.Unlock()

	if !ok || time.Now().After(codeRec.ExpiresAt) {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid or expired authorization code")
		return
	}
	if codeRec.ClientID != client.ClientID || codeRec.RedirectURI != redirectURI {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "authorization code binding mismatch")
		return
	}
	if subtle.ConstantTimeCompare([]byte(pkceS256(verifier)), []byte(codeRec.CodeChallenge)) != 1 {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	if reqRes := r.PostFormValue("resource"); reqRes != "" {
		norm, err := p.normalizeResource(reqRes)
		if err != nil || norm != codeRec.Resource {
			writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource mismatch")
			return
		}
	}

	p.issueTokens(w, client.ClientID, codeRec.Subject, codeRec.Scope, codeRec.Resource, "")
}

func (p *Proxy) handleRefreshGrant(w http.ResponseWriter, r *http.Request, client RegisteredClient) {
	rawRefresh := r.PostFormValue("refresh_token")
	if rawRefresh == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
		return
	}
	oldRec, nextRefresh, err := p.store.rotateRefresh(rawRefresh, client.ClientID, p.cfg.RefreshTokenTTL)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", err.Error())
		return
	}
	if !p.isAllowedSubject(oldRec.Subject) {
		_ = p.store.revokeRefresh(nextRefresh, client.ClientID)
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "subject no longer authorized")
		return
	}
	if reqRes := r.PostFormValue("resource"); reqRes != "" {
		norm, err := p.normalizeResource(reqRes)
		if err != nil || norm != oldRec.Resource {
			writeOAuthError(w, http.StatusBadRequest, "invalid_target", "resource mismatch")
			return
		}
	}
	p.issueTokens(w, client.ClientID, oldRec.Subject, oldRec.Scope, oldRec.Resource, nextRefresh)
}

func (p *Proxy) issueTokens(w http.ResponseWriter, clientID, subject, scope, resource, existingRefresh string) {
	now := time.Now()
	jti, err := randomToken(16)
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to mint token id")
		return
	}
	access, err := signHS256(p.cfg.SigningKey, accessClaims{
		Iss:      p.cfg.PublicURL,
		Sub:      subject,
		Aud:      resource,
		ClientID: clientID,
		Scope:    scope,
		JTI:      jti,
		Iat:      now.Unix(),
		Exp:      now.Add(p.cfg.AccessTokenTTL).Unix(),
	})
	if err != nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to sign access token")
		return
	}

	refresh := existingRefresh
	if refresh == "" {
		refresh, err = randomToken(32)
		if err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to mint refresh token")
			return
		}
		if err := p.store.saveRefresh(RefreshTokenRecord{
			TokenHash: hashSecret(refresh),
			ClientID:  clientID,
			Subject:   subject,
			Scope:     scope,
			Resource:  resource,
			ExpiresAt: now.Add(p.cfg.RefreshTokenTTL).Unix(),
			CreatedAt: now.Unix(),
		}); err != nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to persist refresh token")
			return
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"access_token":  access,
		"token_type":    "Bearer",
		"expires_in":    int(p.cfg.AccessTokenTTL.Seconds()),
		"refresh_token": refresh,
		"scope":         scope,
	})
}

func (p *Proxy) handleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		w.WriteHeader(http.StatusOK)
		return
	}
	token := r.PostFormValue("token")
	if token != "" {
		clientID := r.PostFormValue("client_id")
		if basicID, _, ok := r.BasicAuth(); ok && clientID == "" {
			clientID = basicID
		}
		_ = p.store.revokeRefresh(token, clientID)
	}
	w.WriteHeader(http.StatusOK)
}

func (p *Proxy) discoverOIDC(ctx context.Context) (*oidcDiscovery, error) {
	p.oidcMu.Lock()
	if p.oidcMeta != nil && time.Since(p.oidcFetched) < oidcDiscoveryTTL {
		meta := p.oidcMeta
		p.oidcMu.Unlock()
		return meta, nil
	}
	p.oidcMu.Unlock()

	discURL := p.cfg.Issuer + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return nil, fmt.Errorf("build OIDC discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := p.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch OIDC discovery: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("OIDC discovery returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJSONBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read OIDC discovery: %w", err)
	}
	var meta oidcDiscovery
	if err := json.Unmarshal(body, &meta); err != nil {
		return nil, fmt.Errorf("parse OIDC discovery: %w", err)
	}
	if meta.Issuer == "" || meta.AuthorizationEndpoint == "" || meta.TokenEndpoint == "" || meta.JWKSURI == "" {
		return nil, errors.New("OIDC discovery missing required endpoints")
	}

	p.oidcMu.Lock()
	p.oidcMeta = &meta
	p.oidcFetched = time.Now()
	p.oidcMu.Unlock()
	return &meta, nil
}

func (p *Proxy) normalizeResource(raw string) (string, error) {
	canonical := p.cfg.ResourceURL()
	if strings.TrimSpace(raw) == "" {
		return canonical, nil
	}
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == strings.TrimRight(canonical, "/") || trimmed == p.cfg.PublicURL {
		return canonical, nil
	}
	return "", fmt.Errorf("resource %q does not match %q", raw, canonical)
}

func (p *Proxy) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state, code, desc string) {
	u, err := url.Parse(redirectURI)
	if err != nil {
		http.Error(w, desc, http.StatusBadRequest)
		return
	}
	q := u.Query()
	q.Set("error", code)
	if desc != "" {
		q.Set("error_description", desc)
	}
	if state != "" {
		q.Set("state", state)
	}
	q.Set("iss", p.cfg.PublicURL)
	u.RawQuery = q.Encode()
	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (p *Proxy) deleteTxn(id string) {
	p.ephemeralMu.Lock()
	defer p.ephemeralMu.Unlock()
	if txn, ok := p.txns[id]; ok {
		if txn.UpstreamState != "" {
			delete(p.upStates, txn.UpstreamState)
		}
		delete(p.txns, id)
	}
}

func (p *Proxy) pruneEphemeralLocked(now time.Time) {
	for id, txn := range p.txns {
		if now.After(txn.ExpiresAt) {
			if txn.UpstreamState != "" {
				delete(p.upStates, txn.UpstreamState)
			}
			delete(p.txns, id)
		}
	}
	for code, rec := range p.codes {
		if now.After(rec.ExpiresAt) {
			delete(p.codes, code)
		}
	}
	nowUnix := now.Unix()
	for k, exp := range p.seenJTIs {
		if exp+int64(jwtClockSkew.Seconds()) < nowUnix {
			delete(p.seenJTIs, k)
		}
	}
}

func pkceS256(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeOAuthError(w http.ResponseWriter, status int, code, desc string) {
	writeJSON(w, status, map[string]string{
		"error":             code,
		"error_description": desc,
	})
}
