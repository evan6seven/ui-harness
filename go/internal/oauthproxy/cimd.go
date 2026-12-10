package oauthproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	maxCIMDBodyBytes = 64 * 1024
	cimdCacheTTL     = 5 * time.Minute
)

// matchURLPattern checks whether rawURL matches a structured URL pattern.
// Patterns may contain "*" wildcards in host, port (e.g. ":*"), or path
// components. Each component is matched independently so a wildcard in one
// component cannot cross into another.
func matchURLPattern(pattern, rawURL string) bool {
	u, ok := parseCleanURL(rawURL)
	if !ok {
		return false
	}
	pScheme, pHost, pPort, pPath, pQuery, ok := splitPatternURL(pattern)
	if !ok {
		return false
	}
	if !strings.EqualFold(u.Scheme, pScheme) {
		return false
	}
	if !matchGlob(strings.ToLower(pHost), strings.ToLower(u.Hostname())) {
		return false
	}
	uPort := u.Port()
	switch pPort {
	case "":
		if uPort != "" {
			return false
		}
	case "*":
		if uPort == "" {
			return false
		}
		for i := range len(uPort) {
			if uPort[i] < '0' || uPort[i] > '9' {
				return false
			}
		}
	default:
		if uPort != pPort {
			return false
		}
	}
	uPath := u.EscapedPath()
	if uPath == "" {
		uPath = "/"
	}
	if !matchGlob(pPath, uPath) {
		return false
	}
	if pQuery != "" && !matchGlob(pQuery, u.RawQuery) {
		return false
	}
	return true
}

func parseCleanURL(raw string) (*url.URL, bool) {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, false
	}
	if hasDotSegment(u.Path) || hasDotSegment(u.EscapedPath()) {
		return nil, false
	}
	return u, true
}

func hasDotSegment(p string) bool {
	for seg := range strings.SplitSeq(p, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

func splitPatternURL(pattern string) (scheme, host, port, path, query string, ok bool) {
	idx := strings.Index(pattern, "://")
	if idx <= 0 {
		return "", "", "", "", "", false
	}
	scheme = pattern[:idx]
	rest := pattern[idx+3:]
	if qIdx := strings.IndexByte(rest, '?'); qIdx >= 0 {
		query = rest[qIdx+1:]
		rest = rest[:qIdx]
	}
	if fIdx := strings.IndexByte(rest, '#'); fIdx >= 0 {
		return "", "", "", "", "", false
	}
	var authority string
	if slashIdx := strings.IndexByte(rest, '/'); slashIdx >= 0 {
		authority = rest[:slashIdx]
		path = rest[slashIdx:]
	} else {
		authority = rest
		path = "/"
	}
	if authority == "" || strings.Contains(authority, "@") {
		return "", "", "", "", "", false
	}
	if strings.HasPrefix(authority, "[") {
		closeIdx := strings.IndexByte(authority, ']')
		if closeIdx < 0 {
			return "", "", "", "", "", false
		}
		host = authority[1:closeIdx]
		tail := authority[closeIdx+1:]
		if tail != "" {
			if !strings.HasPrefix(tail, ":") {
				return "", "", "", "", "", false
			}
			port = tail[1:]
		}
	} else if colonIdx := strings.LastIndexByte(authority, ':'); colonIdx >= 0 {
		host = authority[:colonIdx]
		port = authority[colonIdx+1:]
	} else {
		host = authority
	}
	if host == "" {
		return "", "", "", "", "", false
	}
	return scheme, host, port, path, query, true
}

// matchGlob matches s against pattern where '*' matches zero or more characters.
func matchGlob(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx >= 0 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func matchesAnyURLPattern(patterns []string, rawURL string) bool {
	for _, p := range patterns {
		if matchURLPattern(p, rawURL) {
			return true
		}
	}
	return false
}

func newSSRFSafeClient() *http.Client {
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil {
				return nil, err
			}
			var allowed net.IP
			for _, ipAddr := range ips {
				if isPublicIP(ipAddr.IP) {
					allowed = ipAddr.IP
					break
				}
			}
			if allowed == nil {
				return nil, fmt.Errorf("blocked non-public address for host %q", host)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(allowed.String(), port))
		},
		TLSHandshakeTimeout: 5 * time.Second,
	}
	return &http.Client{
		Timeout:   8 * time.Second,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not permitted for CIMD metadata fetches")
		},
	}
}

func isPublicIP(ip net.IP) bool {
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
		return false
	}
	// Block CGNAT 100.64.0.0/10 (Tailscale tailnet space) as well.
	if cgnat := netip.MustParsePrefix("100.64.0.0/10"); cgnat.Contains(addr) {
		return false
	}
	return addr.IsGlobalUnicast()
}

type cimdCacheEntry struct {
	client    RegisteredClient
	fetchedAt time.Time
}

type cimdResolver struct {
	client          *http.Client
	allowedPatterns []string
	allowHTTP       bool
	mu              sync.Mutex
	cache           map[string]cimdCacheEntry
}

func newCIMDResolver(client *http.Client, allowedPatterns []string, allowHTTP bool) *cimdResolver {
	if client == nil {
		client = newSSRFSafeClient()
	}
	return &cimdResolver{
		client:          client,
		allowedPatterns: append([]string(nil), allowedPatterns...),
		allowHTTP:       allowHTTP,
		cache:           map[string]cimdCacheEntry{},
	}
}

func (r *cimdResolver) enabled() bool {
	return len(r.allowedPatterns) > 0
}

func (r *cimdResolver) isCIMDURL(clientID string) bool {
	u, ok := parseCleanURL(clientID)
	if !ok {
		return false
	}
	if u.Scheme == "https" {
		return u.Path != "" && u.Path != "/"
	}
	if r.allowHTTP && u.Scheme == "http" {
		return u.Path != "" && u.Path != "/"
	}
	return false
}

func (r *cimdResolver) resolve(ctx context.Context, clientID string) (RegisteredClient, error) {
	if !r.enabled() {
		return RegisteredClient{}, errors.New("CIMD is not enabled")
	}
	if !r.isCIMDURL(clientID) {
		return RegisteredClient{}, errors.New("client_id is not a valid CIMD URL")
	}
	if !matchesAnyURLPattern(r.allowedPatterns, clientID) {
		return RegisteredClient{}, fmt.Errorf("CIMD client_id %q is not allowlisted", clientID)
	}

	r.mu.Lock()
	if entry, ok := r.cache[clientID]; ok && time.Since(entry.fetchedAt) < cimdCacheTTL {
		r.mu.Unlock()
		return entry.client, nil
	}
	r.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, clientID, nil)
	if err != nil {
		return RegisteredClient{}, fmt.Errorf("build CIMD request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return RegisteredClient{}, fmt.Errorf("fetch CIMD document: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return RegisteredClient{}, fmt.Errorf("CIMD endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCIMDBodyBytes+1))
	if err != nil {
		return RegisteredClient{}, fmt.Errorf("read CIMD document: %w", err)
	}
	if len(body) > maxCIMDBodyBytes {
		return RegisteredClient{}, errors.New("CIMD document exceeds size limit")
	}

	var doc struct {
		ClientID                string   `json:"client_id"`
		ClientName              string   `json:"client_name"`
		RedirectURIs            []string `json:"redirect_uris"`
		TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
		GrantTypes              []string `json:"grant_types"`
		ResponseTypes           []string `json:"response_types"`
		Scope                   string   `json:"scope"`
		JWKSURI                 string   `json:"jwks_uri"`
		JWKS                    *jwkSet  `json:"jwks"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return RegisteredClient{}, fmt.Errorf("parse CIMD document: %w", err)
	}
	if doc.ClientID != clientID {
		return RegisteredClient{}, fmt.Errorf("CIMD document client_id %q does not match %q", doc.ClientID, clientID)
	}
	if len(doc.RedirectURIs) == 0 {
		return RegisteredClient{}, errors.New("CIMD document contains no redirect_uris")
	}
	authMethod := doc.TokenEndpointAuthMethod
	if authMethod == "" {
		authMethod = "none"
	}
	switch authMethod {
	case "none":
	case "private_key_jwt":
		if doc.JWKSURI == "" && (doc.JWKS == nil || len(doc.JWKS.Keys) == 0) {
			return RegisteredClient{}, errors.New("CIMD private_key_jwt client requires jwks or jwks_uri")
		}
		if doc.JWKSURI != "" {
			ju, ok := parseCleanURL(doc.JWKSURI)
			if !ok || (ju.Scheme != "https" && !(r.allowHTTP && ju.Scheme == "http")) {
				return RegisteredClient{}, fmt.Errorf("invalid CIMD jwks_uri %q", doc.JWKSURI)
			}
		}
	default:
		return RegisteredClient{}, fmt.Errorf("unsupported CIMD token_endpoint_auth_method %q", authMethod)
	}

	c := RegisteredClient{
		ClientID:                doc.ClientID,
		ClientName:              doc.ClientName,
		RedirectURIs:            doc.RedirectURIs,
		TokenEndpointAuthMethod: authMethod,
		GrantTypes:              doc.GrantTypes,
		ResponseTypes:           doc.ResponseTypes,
		Scope:                   doc.Scope,
		JWKSURI:                 doc.JWKSURI,
		JWKS:                    doc.JWKS,
		CreatedAt:               time.Now().Unix(),
		IsCIMD:                  true,
	}

	r.mu.Lock()
	r.cache[clientID] = cimdCacheEntry{client: c, fetchedAt: time.Now()}
	r.mu.Unlock()
	return c, nil
}
