package storage_test

import (
	"testing"
	"time"

	"github.com/itsmeabde/goauth2/storage"
	"golang.org/x/crypto/bcrypt"
)

func TestClient_ValidateSecret(t *testing.T) {
	rawSecret := "my-super-secret-password"
	hashedSecret, err := bcrypt.GenerateFromPassword([]byte(rawSecret), bcrypt.DefaultCost)
	if err != nil {
		t.Fatalf("failed to bcrypt hash secret: %v", err)
	}

	bcryptClient := &storage.Client{
		ID:     "client-bcrypt",
		Secret: string(hashedSecret),
	}

	// Valid bcrypt secret
	if !bcryptClient.ValidateSecret(rawSecret) {
		t.Errorf("expected ValidateSecret to return true for correct bcrypt secret")
	}

	// Invalid bcrypt secret
	if bcryptClient.ValidateSecret("wrong-secret") {
		t.Errorf("expected ValidateSecret to return false for incorrect secret")
	}

	// Plaintext fallback client
	plainClient := &storage.Client{
		ID:     "client-plain",
		Secret: "plain-secret-value",
	}

	if !plainClient.ValidateSecret("plain-secret-value") {
		t.Errorf("expected ValidateSecret to return true for matching plaintext secret")
	}
	if plainClient.ValidateSecret("wrong-plain-secret") {
		t.Errorf("expected ValidateSecret to return false for mismatched plaintext secret")
	}

	// Empty secret handling
	emptySecretClient := &storage.Client{
		ID:     "client-empty",
		Secret: "",
	}
	if !emptySecretClient.ValidateSecret("") {
		t.Errorf("expected ValidateSecret to return true for empty secret")
	}
	if emptySecretClient.ValidateSecret("non-empty") {
		t.Errorf("expected ValidateSecret to return false for non-empty secret on empty client secret")
	}
}

func TestClient_Helpers(t *testing.T) {
	client := &storage.Client{
		ID:            "client-1",
		RedirectURIs:  []string{"https://example.com/cb", "https://app.example.com/cb"},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"read", "write", "profile"},
	}

	// Redirect URIs
	if !client.HasRedirectURI("https://example.com/cb") {
		t.Errorf("expected true for existing redirect URI")
	}
	if client.HasRedirectURI("https://attacker.com/cb") {
		t.Errorf("expected false for invalid redirect URI")
	}

	// Grant types
	if !client.HasGrantType("authorization_code") {
		t.Errorf("expected true for authorized grant type")
	}
	if client.HasGrantType("client_credentials") {
		t.Errorf("expected false for unauthorized grant type")
	}

	// Response types
	if !client.HasResponseType("code") {
		t.Errorf("expected true for valid response type")
	}
	if client.HasResponseType("token") {
		t.Errorf("expected false for invalid response type")
	}

	// Scopes
	if !client.HasScope("read") {
		t.Errorf("expected true for scope 'read'")
	}
	if !client.HasScope("read write") {
		t.Errorf("expected true for scopes 'read write'")
	}
	if client.HasScope("admin") {
		t.Errorf("expected false for scope 'admin'")
	}
	if client.HasScope("read admin") {
		t.Errorf("expected false for scope containing 'admin'")
	}
}

func TestAuthCode_IsExpired(t *testing.T) {
	validCode := &storage.AuthCode{
		ExpiresAt: time.Now().Add(5 * time.Minute),
	}
	if validCode.IsExpired() {
		t.Errorf("expected validCode to not be expired")
	}

	expiredCode := &storage.AuthCode{
		ExpiresAt: time.Now().Add(-1 * time.Minute),
	}
	if !expiredCode.IsExpired() {
		t.Errorf("expected expiredCode to be expired")
	}
}

func TestToken_IsExpiredAndActive(t *testing.T) {
	tok := &storage.Token{
		AccessExpiresAt:  time.Now().Add(1 * time.Hour),
		RefreshExpiresAt: time.Now().Add(24 * time.Hour),
		IsRevoked:        false,
	}

	if tok.IsAccessExpired() {
		t.Errorf("expected access token to not be expired")
	}
	if tok.IsRefreshExpired() {
		t.Errorf("expected refresh token to not be expired")
	}
	if !tok.IsActive() {
		t.Errorf("expected token to be active")
	}

	// Revoked token
	tok.IsRevoked = true
	if tok.IsActive() {
		t.Errorf("expected revoked token to not be active")
	}

	// Expired token
	expiredTok := &storage.Token{
		AccessExpiresAt:  time.Now().Add(-1 * time.Hour),
		RefreshExpiresAt: time.Now().Add(-1 * time.Hour),
		IsRevoked:        false,
	}
	if !expiredTok.IsAccessExpired() {
		t.Errorf("expected access token to be expired")
	}
	if !expiredTok.IsRefreshExpired() {
		t.Errorf("expected refresh token to be expired")
	}
	// Zero RefreshExpiresAt
	zeroRefreshTok := &storage.Token{
		AccessExpiresAt: time.Now().Add(1 * time.Hour),
		IsRevoked:       false,
	}
	if zeroRefreshTok.IsRefreshExpired() {
		t.Errorf("expected token with zero RefreshExpiresAt to not be refresh expired")
	}
}

func TestClient_EmptyScopes(t *testing.T) {
	client := &storage.Client{
		ID:     "client-no-scope",
		Scopes: []string{},
	}
	if !client.HasScope("") {
		t.Errorf("expected HasScope(\"\") to be true")
	}
	if client.HasScope("read") {
		t.Errorf("expected HasScope(\"read\") to be false when client has no scopes")
	}
}

