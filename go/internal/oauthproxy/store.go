package oauthproxy

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// RegisteredClient represents a downstream OAuth client registered via DCR or
// resolved from an allowlisted CIMD document.
type RegisteredClient struct {
	ClientID                string   `json:"client_id"`
	ClientSecretHash        string   `json:"client_secret_hash,omitempty"`
	ClientName              string   `json:"client_name,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	GrantTypes              []string `json:"grant_types,omitempty"`
	ResponseTypes           []string `json:"response_types,omitempty"`
	Scope                   string   `json:"scope,omitempty"`
	JWKSURI                 string   `json:"jwks_uri,omitempty"`
	JWKS                    *jwkSet  `json:"jwks,omitempty"`
	CreatedAt               int64    `json:"created_at"`
	IsCIMD                  bool     `json:"-"`
}

// RefreshTokenRecord stores a hashed refresh token bound to a client and subject.
type RefreshTokenRecord struct {
	TokenHash string `json:"token_hash"`
	ClientID  string `json:"client_id"`
	Subject   string `json:"subject"`
	Scope     string `json:"scope"`
	Resource  string `json:"resource"`
	ExpiresAt int64  `json:"expires_at"`
	CreatedAt int64  `json:"created_at"`
}

type store struct {
	mu        sync.Mutex
	dir       string
	clients   map[string]RegisteredClient
	refreshes map[string]RefreshTokenRecord
}

func newStore(dir string) (*store, error) {
	s := &store{
		dir:       dir,
		clients:   map[string]RegisteredClient{},
		refreshes: map[string]RefreshTokenRecord{},
	}
	if dir == "" {
		return s, nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create oauth state dir: %w", err)
	}
	if err := readJSONIfExists(filepath.Join(dir, "clients.json"), &s.clients); err != nil {
		return nil, fmt.Errorf("load oauth clients: %w", err)
	}
	if err := readJSONIfExists(filepath.Join(dir, "refresh_tokens.json"), &s.refreshes); err != nil {
		return nil, fmt.Errorf("load oauth refresh tokens: %w", err)
	}
	s.pruneExpiredLocked(time.Now().Unix())
	return s, nil
}

func (s *store) getClient(clientID string) (RegisteredClient, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.clients[clientID]
	return c, ok
}

func (s *store) saveClient(c RegisteredClient) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[c.ClientID] = c
	return s.persistClientsLocked()
}

func (s *store) saveRefresh(rec RefreshTokenRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(time.Now().Unix())
	s.refreshes[rec.TokenHash] = rec
	return s.persistRefreshesLocked()
}

// rotateRefresh atomically validates and replaces an existing refresh token.
func (s *store) rotateRefresh(oldToken, clientID string, ttl time.Duration) (oldRec RefreshTokenRecord, newRaw string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	s.pruneExpiredLocked(now)
	oldHash := hashSecret(oldToken)
	rec, ok := s.refreshes[oldHash]
	if !ok {
		return RefreshTokenRecord{}, "", errors.New("invalid or expired refresh token")
	}
	if rec.ClientID != clientID {
		return RefreshTokenRecord{}, "", errors.New("refresh token client mismatch")
	}
	if rec.ExpiresAt <= now {
		delete(s.refreshes, oldHash)
		_ = s.persistRefreshesLocked()
		return RefreshTokenRecord{}, "", errors.New("refresh token expired")
	}
	newRaw, err = randomToken(32)
	if err != nil {
		return RefreshTokenRecord{}, "", err
	}
	delete(s.refreshes, oldHash)
	next := RefreshTokenRecord{
		TokenHash: hashSecret(newRaw),
		ClientID:  rec.ClientID,
		Subject:   rec.Subject,
		Scope:     rec.Scope,
		Resource:  rec.Resource,
		ExpiresAt: time.Now().Add(ttl).Unix(),
		CreatedAt: now,
	}
	s.refreshes[next.TokenHash] = next
	if err := s.persistRefreshesLocked(); err != nil {
		return RefreshTokenRecord{}, "", err
	}
	return rec, newRaw, nil
}

func (s *store) revokeRefresh(rawToken, clientID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	h := hashSecret(rawToken)
	rec, ok := s.refreshes[h]
	if !ok {
		return nil
	}
	if clientID != "" && rec.ClientID != clientID {
		return nil
	}
	delete(s.refreshes, h)
	return s.persistRefreshesLocked()
}

func (s *store) pruneExpiredLocked(now int64) {
	for h, rec := range s.refreshes {
		if rec.ExpiresAt <= now {
			delete(s.refreshes, h)
		}
	}
}

func (s *store) persistClientsLocked() error {
	if s.dir == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.clients, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "clients.json"), data, 0o600)
}

func (s *store) persistRefreshesLocked() error {
	if s.dir == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.refreshes, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(s.dir, "refresh_tokens.json"), data, 0o600)
}

func readJSONIfExists(path string, dst any) error {
	data, err := os.ReadFile(path) //nolint:gosec // Internal state file inside configured StateDir.
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	return json.Unmarshal(data, dst)
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := func() { _ = os.Remove(tmpName) }
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		cleanup()
		return err
	}
	if err := tmp.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

func hashSecret(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func randomToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
