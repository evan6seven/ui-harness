package oauthproxy

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	jwtClockSkew      = 60 * time.Second
	maxJWKSBodyBytes  = 256 * 1024
	jwksCacheTTL      = 5 * time.Minute
	jwksMinRefreshGap = 10 * time.Second
)

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ,omitempty"`
	Kid string `json:"kid,omitempty"`
}

// accessClaims are the claims minted into downstream HS256 JWT access tokens.
type accessClaims struct {
	Iss      string `json:"iss"`
	Sub      string `json:"sub"`
	Aud      string `json:"aud"`
	ClientID string `json:"client_id"`
	Scope    string `json:"scope,omitempty"`
	JTI      string `json:"jti"`
	Iat      int64  `json:"iat"`
	Exp      int64  `json:"exp"`
}

func signHS256(key []byte, claims any) (string, error) {
	hdrBytes, err := json.Marshal(jwtHeader{Alg: "HS256", Typ: "JWT"})
	if err != nil {
		return "", err
	}
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(payloadBytes)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func verifyHS256(key []byte, token string, out any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("invalid JWT header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return errors.New("invalid JWT header JSON")
	}
	if hdr.Alg != "HS256" {
		return fmt.Errorf("unexpected JWT alg %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("invalid JWT signature encoding")
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(sig, mac.Sum(nil)) {
		return errors.New("invalid JWT signature")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid JWT payload encoding")
	}
	if err := json.Unmarshal(payloadBytes, out); err != nil {
		return errors.New("invalid JWT payload JSON")
	}
	return nil
}

// jwk represents a JSON Web Key (RFC 7517).
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid,omitempty"`
	// RSA
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`
	// EC / OKP
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

func (k jwk) publicKey() (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nb) == 0 {
			return nil, errors.New("invalid RSA modulus")
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) == 0 || len(eb) > 8 {
			return nil, errors.New("invalid RSA exponent")
		}
		var e int
		for _, b := range eb {
			e = (e << 8) | int(b)
		}
		if e < 3 || e%2 == 0 {
			return nil, errors.New("invalid RSA exponent value")
		}
		n := new(big.Int).SetBytes(nb)
		if n.BitLen() < 2048 {
			return nil, errors.New("RSA key smaller than 2048 bits")
		}
		return &rsa.PublicKey{N: n, E: e}, nil

	case "EC":
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported EC curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) == 0 {
			return nil, errors.New("invalid EC x coordinate")
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil || len(yb) == 0 {
			return nil, errors.New("invalid EC y coordinate")
		}
		curve := elliptic.P256()
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !curve.IsOnCurve(x, y) {
			return nil, errors.New("EC point not on P-256")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil

	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 public key")
		}
		return ed25519.PublicKey(xb), nil

	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

func verifyAsymmetricSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		key, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch for RS256")
		}
		sum := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig)
	case "ES256":
		key, ok := pub.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() {
			return errors.New("key type mismatch for ES256")
		}
		if len(sig) != 64 {
			return errors.New("invalid ES256 signature length")
		}
		sum := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(key, sum[:], r, s) {
			return errors.New("invalid ES256 signature")
		}
		return nil
	case "EdDSA":
		key, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch for EdDSA")
		}
		if !ed25519.Verify(key, signingInput, sig) {
			return errors.New("invalid EdDSA signature")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWT signing algorithm %q", alg)
	}
}

// audienceClaim unmarshals a JWT "aud" claim that may be a single string or an array of strings.
type audienceClaim []string

func (a *audienceClaim) UnmarshalJSON(data []byte) error {
	var single string
	if err := json.Unmarshal(data, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	*a = list
	return nil
}

func (a audienceClaim) contains(target string) bool {
	return slices.Contains(a, target)
}

type standardJWTClaims struct {
	Iss   string        `json:"iss"`
	Sub   string        `json:"sub"`
	Aud   audienceClaim `json:"aud"`
	Exp   int64         `json:"exp"`
	Nbf   int64         `json:"nbf"`
	Iat   int64         `json:"iat"`
	JTI   string        `json:"jti"`
	Nonce string        `json:"nonce"`
}

func parseUnverifiedJWT(token string) (jwtHeader, []byte, []byte, []byte, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return jwtHeader{}, nil, nil, nil, errors.New("malformed JWT")
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return jwtHeader{}, nil, nil, nil, errors.New("invalid JWT header encoding")
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return jwtHeader{}, nil, nil, nil, errors.New("invalid JWT header JSON")
	}
	if hdr.Alg == "" || strings.EqualFold(hdr.Alg, "none") {
		return jwtHeader{}, nil, nil, nil, errors.New("JWT algorithm none is forbidden")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return jwtHeader{}, nil, nil, nil, errors.New("invalid JWT payload encoding")
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return jwtHeader{}, nil, nil, nil, errors.New("invalid JWT signature encoding")
	}
	return hdr, []byte(parts[0] + "." + parts[1]), payloadBytes, sig, nil
}

func verifyJWTWithKeys(token string, keys []jwk) (standardJWTClaims, error) {
	hdr, signingInput, payloadBytes, sig, err := parseUnverifiedJWT(token)
	if err != nil {
		return standardJWTClaims{}, err
	}
	var lastErr error
	matched := 0
	for _, k := range keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if hdr.Kid != "" && k.Kid != "" && k.Kid != hdr.Kid {
			continue
		}
		if k.Alg != "" && k.Alg != hdr.Alg {
			continue
		}
		pub, err := k.publicKey()
		if err != nil {
			lastErr = err
			continue
		}
		matched++
		if err := verifyAsymmetricSignature(hdr.Alg, pub, signingInput, sig); err == nil {
			var claims standardJWTClaims
			if err := json.Unmarshal(payloadBytes, &claims); err != nil {
				return standardJWTClaims{}, errors.New("invalid JWT claims JSON")
			}
			return claims, nil
		} else {
			lastErr = err
		}
	}
	if matched == 0 {
		return standardJWTClaims{}, fmt.Errorf("no matching JWK for alg=%q kid=%q", hdr.Alg, hdr.Kid)
	}
	return standardJWTClaims{}, fmt.Errorf("JWT signature verification failed: %w", lastErr)
}

type jwksCacheEntry struct {
	keys      []jwk
	fetchedAt time.Time
}

type jwksCache struct {
	mu      sync.Mutex
	entries map[string]jwksCacheEntry
}

func newJWKSCache() *jwksCache {
	return &jwksCache{entries: map[string]jwksCacheEntry{}}
}

func (c *jwksCache) getKeys(ctx context.Context, client *http.Client, jwksURI string, forceRefresh bool) ([]jwk, error) {
	now := time.Now()
	c.mu.Lock()
	entry, ok := c.entries[jwksURI]
	if ok && !forceRefresh && now.Sub(entry.fetchedAt) < jwksCacheTTL {
		keys := entry.keys
		c.mu.Unlock()
		return keys, nil
	}
	if ok && forceRefresh && now.Sub(entry.fetchedAt) < jwksMinRefreshGap {
		keys := entry.keys
		c.mu.Unlock()
		return keys, nil
	}
	c.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, fmt.Errorf("build JWKS request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch JWKS: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS endpoint returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBodyBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read JWKS: %w", err)
	}
	if len(body) > maxJWKSBodyBytes {
		return nil, errors.New("JWKS response exceeds size limit")
	}
	var set jwkSet
	if err := json.Unmarshal(body, &set); err != nil {
		return nil, fmt.Errorf("parse JWKS: %w", err)
	}
	if len(set.Keys) == 0 {
		return nil, errors.New("JWKS contains no keys")
	}

	c.mu.Lock()
	c.entries[jwksURI] = jwksCacheEntry{keys: set.Keys, fetchedAt: time.Now()}
	c.mu.Unlock()
	return set.Keys, nil
}

func (c *jwksCache) verifyJWT(ctx context.Context, client *http.Client, jwksURI, token string) (standardJWTClaims, error) {
	keys, err := c.getKeys(ctx, client, jwksURI, false)
	if err != nil {
		return standardJWTClaims{}, err
	}
	claims, err := verifyJWTWithKeys(token, keys)
	if err == nil {
		return claims, nil
	}
	// Retry once with a forced refresh in case the issuer rotated keys.
	refreshed, rerr := c.getKeys(ctx, client, jwksURI, true)
	if rerr != nil {
		return standardJWTClaims{}, err
	}
	return verifyJWTWithKeys(token, refreshed)
}
