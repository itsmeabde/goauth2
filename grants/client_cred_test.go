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

func setupClientCredTest() (storage.Store, token.TokenGenerator) {
	store := memory.NewStore()
	tokenGen := token.NewOpaqueEngine(32)
	return store, tokenGen
}

func TestClientCredentials_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "client-secret-123",
		Name:       "Test App",
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"read", "write"},
		IsPublic:   false,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	if err := store.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to save client: %v", err)
	}

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)
	if handler.GrantType() != "client_credentials" {
		t.Fatalf("expected grant type client_credentials, got %s", handler.GrantType())
	}

	req := &grants.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "client-1",
		ClientSecret: "client-secret-123",
		Scope:        "read",
		RawForm:      url.Values{},
		Context:      ctx,
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.AccessToken == "" {
		t.Fatal("expected access token to be non-empty")
	}
	if resp.TokenType != "Bearer" {
		t.Fatalf("expected token type Bearer, got %s", resp.TokenType)
	}
	if resp.RefreshToken != "" {
		t.Fatalf("expected no refresh token for client credentials, got %s", resp.RefreshToken)
	}
	if resp.Scope != "read" {
		t.Fatalf("expected scope read, got %s", resp.Scope)
	}
	if resp.ExpiresIn != 3600 {
		t.Fatalf("expected expires in 3600, got %d", resp.ExpiresIn)
	}

	// Verify token was stored in store
	tok, err := store.GetTokenByAccess(ctx, resp.AccessToken)
	if err != nil {
		t.Fatalf("failed to get token from store: %v", err)
	}
	if tok.ClientID != "client-1" || tok.Scope != "read" {
		t.Fatalf("stored token mismatch: %+v", tok)
	}
}

func TestClientCredentials_DefaultScope(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		Name:       "Test App",
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"read", "write"},
		IsPublic:   false,
		CreatedAt:  time.Now(),
		UpdatedAt:  time.Now(),
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "client-1",
		ClientSecret: "secret",
		Scope:        "", // empty scope
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if resp.Scope != "read write" {
		t.Fatalf("expected default scope 'read write', got '%s'", resp.Scope)
	}
}

func TestClientCredentials_InvalidClient(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)

	// Missing client_id
	_, err := handler.HandleToken(ctx, &grants.TokenRequest{GrantType: "client_credentials"})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidClient.Err {
		t.Fatalf("expected invalid_client error, got %v", err)
	}

	// Non-existent client
	_, err = handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "unknown",
		ClientSecret: "secret",
	})
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidClient.Err {
		t.Fatalf("expected invalid_client error, got %v", err)
	}
}

func TestClientCredentials_InvalidSecret(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "correct-secret",
		Name:       "Test App",
		GrantTypes: []string{"client_credentials"},
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "client-1",
		ClientSecret: "wrong-secret",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidClient.Err {
		t.Fatalf("expected invalid_client error, got %v", err)
	}
}

func TestClientCredentials_PublicClientRejected(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	client := &storage.Client{
		ID:         "public-client",
		Name:       "Public App",
		GrantTypes: []string{"client_credentials"},
		IsPublic:   true,
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType: "client_credentials",
		ClientID:  "public-client",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrUnauthorizedClient.Err {
		t.Fatalf("expected unauthorized_client error for public client, got %v", err)
	}
}

func TestClientCredentials_UnauthorizedGrantType(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"authorization_code"}, // client_credentials not allowed
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "client-1",
		ClientSecret: "secret",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrUnauthorizedClient.Err {
		t.Fatalf("expected unauthorized_client error, got %v", err)
	}
}

func TestClientCredentials_InvalidScope(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupClientCredTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"read"},
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewClientCredentials(store, tokenGen, 1*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "client_credentials",
		ClientID:     "client-1",
		ClientSecret: "secret",
		Scope:        "read admin", // admin not permitted
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidScope.Err {
		t.Fatalf("expected invalid_scope error, got %v", err)
	}
}
