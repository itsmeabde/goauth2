package grants_test

import (
	"context"
	"errors"
	"net/url"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/grants"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/storage/memory"
	"github.com/itsmeabde/goauth2/token"
)

func setupRefreshTokenTest() (storage.Store, token.TokenGenerator) {
	store := memory.NewStore()
	tokenGen := token.NewOpaqueEngine(32)
	return store, tokenGen
}

func TestRefreshToken_WithRotation_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"refresh_token"},
		Scopes:     []string{"read", "write"},
		IsPublic:   false,
	}
	_ = store.SaveClient(ctx, client)

	initialToken := &storage.Token{
		AccessTokenID:    "old-access-tok",
		RefreshToken:     "valid-refresh-token",
		ClientID:         "client-1",
		UserID:           "user-1",
		Scope:            "read write",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().Add(-10 * time.Minute), // expired access token
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),     // active refresh token
		IsRevoked:        false,
		CreatedAt:        time.Now().Add(-1 * time.Hour),
	}
	_ = store.SaveToken(ctx, initialToken)

	// Rotation enabled
	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)
	if handler.GrantType() != "refresh_token" {
		t.Fatalf("expected grant type refresh_token, got %s", handler.GrantType())
	}

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
		RefreshToken: "valid-refresh-token",
		Scope:        "read", // narrower scope
		RawForm:      url.Values{},
		Context:      ctx,
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.AccessToken == "" {
		t.Fatal("expected non-empty access token")
	}
	if resp.RefreshToken == "" || resp.RefreshToken == "valid-refresh-token" {
		t.Fatalf("expected new rotated refresh token, got %s", resp.RefreshToken)
	}
	if resp.Scope != "read" {
		t.Fatalf("expected scope read, got %s", resp.Scope)
	}
	if resp.ExpiresIn != 3600 {
		t.Fatalf("expected expires_in 3600, got %d", resp.ExpiresIn)
	}

	// Verify old refresh token is revoked
	oldTok, err := store.GetTokenByRefresh(ctx, "valid-refresh-token")
	if err != nil {
		t.Fatalf("failed to retrieve old token: %v", err)
	}
	if !oldTok.IsRevoked {
		t.Fatal("expected old refresh token to be marked revoked")
	}

	// Verify attempting to refresh with the old token now fails
	_, err = handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant on using revoked refresh token, got %v", err)
	}
}

func TestRefreshToken_WithoutRotation_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"refresh_token"},
		Scopes:     []string{"read", "write"},
		IsPublic:   false,
	}
	_ = store.SaveClient(ctx, client)

	initialToken := &storage.Token{
		AccessTokenID:    "old-access-tok-2",
		RefreshToken:     "static-refresh-token",
		ClientID:         "client-1",
		UserID:           "user-2",
		Scope:            "read write",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().Add(-10 * time.Minute),
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
		IsRevoked:        false,
		CreatedAt:        time.Now().Add(-1 * time.Hour),
	}
	_ = store.SaveToken(ctx, initialToken)

	// Rotation disabled
	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, false)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
		RefreshToken: "static-refresh-token",
		Scope:        "", // empty = inherit original scope
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.AccessToken == "" {
		t.Fatal("expected non-empty access token")
	}
	if resp.RefreshToken != "static-refresh-token" {
		t.Fatalf("expected original refresh token to be preserved, got %s", resp.RefreshToken)
	}
	if resp.Scope != "read write" {
		t.Fatalf("expected scope 'read write', got '%s'", resp.Scope)
	}
}

func TestRefreshToken_ScopeEscalation_Rejected(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"refresh_token"},
		Scopes:     []string{"read", "write", "admin"},
	}
	_ = store.SaveClient(ctx, client)

	initialToken := &storage.Token{
		AccessTokenID:    "access-1",
		RefreshToken:     "refresh-1",
		ClientID:         "client-1",
		UserID:           "user-1",
		Scope:            "read", // only read was granted
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
	}
	_ = store.SaveToken(ctx, initialToken)

	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
		RefreshToken: "refresh-1",
		Scope:        "read write", // escalation
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidScope.Err {
		t.Fatalf("expected invalid_scope error for scope escalation, got %v", err)
	}
}

func TestRefreshToken_ClientMismatch(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client1 := &storage.Client{ID: "client-1", Secret: "secret", GrantTypes: []string{"refresh_token"}}
	client2 := &storage.Client{ID: "client-2", Secret: "secret", GrantTypes: []string{"refresh_token"}}
	_ = store.SaveClient(ctx, client1)
	_ = store.SaveClient(ctx, client2)

	initialToken := &storage.Token{
		AccessTokenID:    "access-1",
		RefreshToken:     "refresh-1",
		ClientID:         "client-1",
		UserID:           "user-1",
		Scope:            "read",
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
	}
	_ = store.SaveToken(ctx, initialToken)

	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-2", // client 2 trying to use client 1's refresh token
		ClientSecret: "secret",
		RefreshToken: "refresh-1",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for client mismatch, got %v", err)
	}
}

func TestRefreshToken_ExpiredToken(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"refresh_token"},
	}
	_ = store.SaveClient(ctx, client)

	initialToken := &storage.Token{
		AccessTokenID:    "access-1",
		RefreshToken:     "refresh-expired",
		ClientID:         "client-1",
		UserID:           "user-1",
		Scope:            "read",
		RefreshExpiresAt: time.Now().Add(-1 * time.Hour), // expired
	}
	_ = store.SaveToken(ctx, initialToken)

	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
		RefreshToken: "refresh-expired",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for expired refresh token, got %v", err)
	}
}

func TestRefreshToken_MissingParams(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	// Missing refresh_token
	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidRequest.Err {
		t.Fatalf("expected invalid_request error for missing refresh token, got %v", err)
	}

	// Missing client_id
	_, err = handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "refresh_token",
		RefreshToken: "some-tok",
	})
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidClient.Err {
		t.Fatalf("expected invalid_client error for missing client_id, got %v", err)
	}
}

func TestRefreshToken_PublicClient_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "public-client-rt",
		IsPublic:   true,
		GrantTypes: []string{"refresh_token"},
		Scopes:     []string{"read"},
	}
	_ = store.SaveClient(ctx, client)

	initialToken := &storage.Token{
		AccessTokenID:    "access-pub",
		RefreshToken:     "refresh-pub",
		ClientID:         "public-client-rt",
		UserID:           "user-pub",
		Scope:            "read",
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
	}
	_ = store.SaveToken(ctx, initialToken)

	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "public-client-rt",
		ClientSecret: "", // No secret for public client
		RefreshToken: "refresh-pub",
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.AccessToken == "" || resp.RefreshToken == "" {
		t.Fatalf("expected access and refresh tokens, got: %+v", resp)
	}
}

func TestRefreshToken_UnauthorizedGrantType(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"authorization_code"}, // refresh_token not permitted
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
		RefreshToken: "refresh-tok",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrUnauthorizedClient.Err {
		t.Fatalf("expected unauthorized_client error, got %v", err)
	}
}

type failingRevokeStore struct {
	storage.Store
}

func (f *failingRevokeStore) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	return errors.New("database failure")
}

func TestRefreshToken_RevocationFailure(t *testing.T) {
	ctx := context.Background()
	memStore, tokenGen := setupRefreshTokenTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"refresh_token"},
		Scopes:     []string{"read"},
	}
	_ = memStore.SaveClient(ctx, client)

	initialToken := &storage.Token{
		AccessTokenID:    "access-1",
		RefreshToken:     "refresh-1",
		ClientID:         "client-1",
		UserID:           "user-1",
		Scope:            "read",
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
	}
	_ = memStore.SaveToken(ctx, initialToken)

	store := &failingRevokeStore{Store: memStore}
	handler := grants.NewRefreshToken(store, tokenGen, 1*time.Hour, 24*time.Hour, true)

	req := &grants.TokenRequest{
		GrantType:    "refresh_token",
		ClientID:     "client-1",
		ClientSecret: "secret",
		RefreshToken: "refresh-1",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrServerError.Err {
		t.Fatalf("expected server_error on revocation failure, got %v", err)
	}
}


