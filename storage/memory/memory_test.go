package memory_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/storage/memory"
)

func TestMemoryStore_Client(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()

	client := &storage.Client{
		ID:            "client-1",
		Secret:        "secret-hash",
		Name:          "Test App",
		RedirectURIs:  []string{"https://example.com/callback"},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"read", "write"},
		IsPublic:      false,
		CreatedAt:     time.Now(),
		UpdatedAt:     time.Now(),
	}

	// Save client
	if err := store.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to save client: %v", err)
	}

	// Get client
	fetchedClient, err := store.GetClient(ctx, "client-1")
	if err != nil {
		t.Fatalf("failed to get client: %v", err)
	}
	if fetchedClient.Name != "Test App" {
		t.Errorf("expected client name 'Test App', got %s", fetchedClient.Name)
	}
	if fetchedClient.ID != "client-1" {
		t.Errorf("expected client ID 'client-1', got %s", fetchedClient.ID)
	}

	// Get non-existent client
	_, err = store.GetClient(ctx, "non-existent")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestMemoryStore_AuthCode(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()

	code := &storage.AuthCode{
		Code:                "test-code-123",
		ClientID:            "client-1",
		UserID:              "user-1",
		RedirectURI:         "https://example.com/callback",
		Scope:               "read",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
		CreatedAt:           time.Now(),
	}

	if err := store.SaveAuthCode(ctx, code); err != nil {
		t.Fatalf("failed to save auth code: %v", err)
	}

	// Consume code
	consumed, err := store.GetAndConsumeAuthCode(ctx, "test-code-123")
	if err != nil {
		t.Fatalf("failed to consume auth code: %v", err)
	}
	if consumed.UserID != "user-1" {
		t.Errorf("expected user ID 'user-1', got %s", consumed.UserID)
	}

	// Re-consumption must fail (single-use)
	_, err = store.GetAndConsumeAuthCode(ctx, "test-code-123")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound on second consumption, got %v", err)
	}

	// Expired code consumption
	expiredCode := &storage.AuthCode{
		Code:        "expired-code",
		ClientID:    "client-1",
		UserID:      "user-2",
		RedirectURI: "https://example.com/callback",
		ExpiresAt:   time.Now().Add(-1 * time.Minute),
		CreatedAt:   time.Now().Add(-2 * time.Minute),
	}
	if err := store.SaveAuthCode(ctx, expiredCode); err != nil {
		t.Fatalf("failed to save expired auth code: %v", err)
	}

	_, err = store.GetAndConsumeAuthCode(ctx, "expired-code")
	if err != storage.ErrExpired {
		t.Fatalf("expected ErrExpired, got %v", err)
	}
}

func TestMemoryStore_Token(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()

	token := &storage.Token{
		AccessTokenID:    "access-token-1",
		RefreshToken:     "refresh-token-1",
		ClientID:         "client-1",
		UserID:           "user-1",
		Scope:            "read",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().Add(1 * time.Hour),
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
		IsRevoked:        false,
		CreatedAt:        time.Now(),
	}

	if err := store.SaveToken(ctx, token); err != nil {
		t.Fatalf("failed to save token: %v", err)
	}

	// Get by Access Token ID
	tok, err := store.GetTokenByAccess(ctx, "access-token-1")
	if err != nil {
		t.Fatalf("failed to get token by access: %v", err)
	}
	if tok.ClientID != "client-1" {
		t.Errorf("expected client ID 'client-1', got %s", tok.ClientID)
	}

	// Get by Refresh Token
	tokByRefresh, err := store.GetTokenByRefresh(ctx, "refresh-token-1")
	if err != nil {
		t.Fatalf("failed to get token by refresh: %v", err)
	}
	if tokByRefresh.AccessTokenID != "access-token-1" {
		t.Errorf("expected access token 'access-token-1', got %s", tokByRefresh.AccessTokenID)
	}

	// Not found lookups
	_, err = store.GetTokenByAccess(ctx, "non-existent-access")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	_, err = store.GetTokenByRefresh(ctx, "non-existent-refresh")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}

	// Revoke Access Token
	if err := store.RevokeAccessToken(ctx, "access-token-1"); err != nil {
		t.Fatalf("failed to revoke access token: %v", err)
	}
	revokedTok, err := store.GetTokenByAccess(ctx, "access-token-1")
	if err != nil || !revokedTok.IsRevoked {
		t.Fatalf("expected token to be revoked")
	}

	// Revoke Refresh Token
	token2 := &storage.Token{
		AccessTokenID:    "access-token-2",
		RefreshToken:     "refresh-token-2",
		ClientID:         "client-2",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().Add(1 * time.Hour),
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
		IsRevoked:        false,
		CreatedAt:        time.Now(),
	}
	if err := store.SaveToken(ctx, token2); err != nil {
		t.Fatalf("failed to save token2: %v", err)
	}

	if err := store.RevokeRefreshToken(ctx, "refresh-token-2"); err != nil {
		t.Fatalf("failed to revoke refresh token: %v", err)
	}
	revokedTok2, err := store.GetTokenByRefresh(ctx, "refresh-token-2")
	if err != nil || !revokedTok2.IsRevoked {
		t.Fatalf("expected refresh token to be revoked")
	}
}

func TestMemoryStore_ConcurrentAccess(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()

	const numWorkers = 50
	var wg sync.WaitGroup
	wg.Add(numWorkers)

	for i := 0; i < numWorkers; i++ {
		go func(workerID int) {
			defer wg.Done()

			clientID := "client-conc"
			_ = store.SaveClient(ctx, &storage.Client{
				ID:   clientID,
				Name: "Concurrent Client",
			})
			_, _ = store.GetClient(ctx, clientID)

			codeStr := "code-conc"
			_ = store.SaveAuthCode(ctx, &storage.AuthCode{
				Code:      codeStr,
				ClientID:  clientID,
				ExpiresAt: time.Now().Add(5 * time.Minute),
			})
			_, _ = store.GetAndConsumeAuthCode(ctx, codeStr)

			accID := "token-conc"
			refID := "ref-conc"
			_ = store.SaveToken(ctx, &storage.Token{
				AccessTokenID: accID,
				RefreshToken:  refID,
				ClientID:      clientID,
			})
			_, _ = store.GetTokenByAccess(ctx, accID)
			_, _ = store.GetTokenByRefresh(ctx, refID)
			_ = store.RevokeAccessToken(ctx, accID)
			_ = store.RevokeRefreshToken(ctx, refID)
		}(i)
	}

	wg.Wait()
}

func TestMemoryStore_ContextCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	store := memory.NewStore()

	if err := store.SaveClient(ctx, &storage.Client{ID: "c1"}); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if _, err := store.GetClient(ctx, "c1"); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if err := store.SaveAuthCode(ctx, &storage.AuthCode{Code: "ac1"}); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if _, err := store.GetAndConsumeAuthCode(ctx, "ac1"); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if err := store.SaveToken(ctx, &storage.Token{AccessTokenID: "t1"}); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if _, err := store.GetTokenByAccess(ctx, "t1"); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if _, err := store.GetTokenByRefresh(ctx, "r1"); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if err := store.RevokeAccessToken(ctx, "t1"); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
	if err := store.RevokeRefreshToken(ctx, "r1"); err != context.Canceled {
		t.Errorf("expected context.Canceled, got %v", err)
	}
}
