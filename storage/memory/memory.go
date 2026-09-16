package memory

import (
	"context"
	"sync"
	"time"

	"github.com/itsmeabde/goauth2/storage"
)

// MemoryStore is an in-memory, thread-safe implementation of storage.Store.
type MemoryStore struct {
	mu         sync.RWMutex
	clients    map[string]*storage.Client
	authCodes  map[string]*storage.AuthCode
	accessTok  map[string]*storage.Token
	refreshTok map[string]*storage.Token
}

var _ storage.Store = (*MemoryStore)(nil)

// NewStore creates and initializes a new MemoryStore.
func NewStore() *MemoryStore {
	return &MemoryStore{
		clients:    make(map[string]*storage.Client),
		authCodes:  make(map[string]*storage.AuthCode),
		accessTok:  make(map[string]*storage.Token),
		refreshTok: make(map[string]*storage.Token),
	}
}

func cloneClient(c *storage.Client) *storage.Client {
	if c == nil {
		return nil
	}
	cp := *c
	if c.RedirectURIs != nil {
		cp.RedirectURIs = append([]string(nil), c.RedirectURIs...)
	}
	if c.GrantTypes != nil {
		cp.GrantTypes = append([]string(nil), c.GrantTypes...)
	}
	if c.ResponseTypes != nil {
		cp.ResponseTypes = append([]string(nil), c.ResponseTypes...)
	}
	if c.Scopes != nil {
		cp.Scopes = append([]string(nil), c.Scopes...)
	}
	return &cp
}

// SaveClient stores or updates a client.
func (s *MemoryStore) SaveClient(ctx context.Context, client *storage.Client) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.clients[client.ID] = cloneClient(client)
	return nil
}

// GetClient retrieves a client by its client ID.
func (s *MemoryStore) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	client, ok := s.clients[clientID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return cloneClient(client), nil
}

// SaveAuthCode stores an authorization code.
func (s *MemoryStore) SaveAuthCode(ctx context.Context, code *storage.AuthCode) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.authCodes[code.Code] = code
	return nil
}

// GetAndConsumeAuthCode retrieves and atomically deletes an authorization code (single-use guarantee).
// If the code has expired, storage.ErrExpired is returned.
func (s *MemoryStore) GetAndConsumeAuthCode(ctx context.Context, code string) (*storage.AuthCode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	authCode, ok := s.authCodes[code]
	if !ok {
		return nil, storage.ErrNotFound
	}

	delete(s.authCodes, code)

	if time.Now().After(authCode.ExpiresAt) {
		return nil, storage.ErrExpired
	}

	return authCode, nil
}

// SaveToken stores an access token and indexes its refresh token if present.
func (s *MemoryStore) SaveToken(ctx context.Context, token *storage.Token) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.accessTok[token.AccessTokenID] = token
	if token.RefreshToken != "" {
		s.refreshTok[token.RefreshToken] = token
	}
	return nil
}

// GetTokenByAccess retrieves a token by its access token ID.
func (s *MemoryStore) GetTokenByAccess(ctx context.Context, accessTokenID string) (*storage.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	token, ok := s.accessTok[accessTokenID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return token, nil
}

// GetTokenByRefresh retrieves a token by its refresh token string.
func (s *MemoryStore) GetTokenByRefresh(ctx context.Context, refreshToken string) (*storage.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	token, ok := s.refreshTok[refreshToken]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return token, nil
}

// RevokeAccessToken marks an access token as revoked.
func (s *MemoryStore) RevokeAccessToken(ctx context.Context, accessTokenID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if tok, ok := s.accessTok[accessTokenID]; ok {
		tok.IsRevoked = true
	}
	return nil
}

// RevokeRefreshToken marks a refresh token as revoked.
func (s *MemoryStore) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if tok, ok := s.refreshTok[refreshToken]; ok {
		tok.IsRevoked = true
	}
	return nil
}

// CleanExpired removes expired authorization codes and expired tokens from memory.
// It returns the total count of purged items.
func (s *MemoryStore) CleanExpired(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC()
	var purged int64

	for code, ac := range s.authCodes {
		if now.After(ac.ExpiresAt) {
			delete(s.authCodes, code)
			purged++
		}
	}

	for id, tok := range s.accessTok {
		if now.After(tok.AccessExpiresAt) {
			if tok.RefreshToken == "" || tok.RefreshExpiresAt.IsZero() || now.After(tok.RefreshExpiresAt) {
				delete(s.accessTok, id)
				if tok.RefreshToken != "" {
					delete(s.refreshTok, tok.RefreshToken)
				}
				purged++
			}
		}
	}

	return purged, nil
}

