package grants_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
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

func setupAuthCodeTest() (storage.Store, token.TokenGenerator) {
	store := memory.NewStore()
	tokenGen := token.NewOpaqueEngine(32)
	return store, tokenGen
}

func computeS256Challenge(verifier string) string {
	h := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func TestAuthCode_PKCE_S256_ConfidentialClient_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "confidential-client",
		Secret:       "secret123",
		Name:         "Confidential App",
		RedirectURIs: []string{"https://example.com/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"read", "write"},
		IsPublic:     false,
	}
	_ = store.SaveClient(ctx, client)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := computeS256Challenge(verifier)

	code := &storage.AuthCode{
		Code:                "valid-auth-code",
		ClientID:            "confidential-client",
		UserID:              "user-42",
		RedirectURI:         "https://example.com/callback",
		Scope:               "read",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
		CreatedAt:           time.Now(),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)
	if handler.GrantType() != "authorization_code" {
		t.Fatalf("expected grant type authorization_code, got %s", handler.GrantType())
	}

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "confidential-client",
		ClientSecret: "secret123",
		Code:         "valid-auth-code",
		RedirectURI:  "https://example.com/callback",
		CodeVerifier: verifier,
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
	if resp.RefreshToken == "" {
		t.Fatal("expected refresh token to be non-empty")
	}
	if resp.TokenType != "Bearer" {
		t.Fatalf("expected Bearer, got %s", resp.TokenType)
	}
	if resp.Scope != "read" {
		t.Fatalf("expected scope read, got %s", resp.Scope)
	}
	if resp.ExpiresIn != 3600 {
		t.Fatalf("expected expires in 3600, got %d", resp.ExpiresIn)
	}

	// Verify token in store
	tok, err := store.GetTokenByAccess(ctx, resp.AccessToken)
	if err != nil {
		t.Fatalf("failed to retrieve access token: %v", err)
	}
	if tok.UserID != "user-42" || tok.ClientID != "confidential-client" {
		t.Fatalf("token mismatch: %+v", tok)
	}

	// Verify replay: second attempt with same code MUST fail
	_, err = handler.HandleToken(ctx, req)
	if err == nil {
		t.Fatal("expected error on replaying auth code, got nil")
	}
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error on replay, got %v", err)
	}
}

func TestAuthCode_PKCE_S256_PublicClient_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "public-client",
		Name:         "SPA App",
		RedirectURIs: []string{"http://localhost:3000/callback"},
		GrantTypes:   []string{"authorization_code"},
		Scopes:       []string{"openid", "profile"},
		IsPublic:     true,
	}
	_ = store.SaveClient(ctx, client)

	verifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	challenge := computeS256Challenge(verifier)

	code := &storage.AuthCode{
		Code:                "public-auth-code",
		ClientID:            "public-client",
		UserID:              "user-100",
		RedirectURI:         "http://localhost:3000/callback",
		Scope:               "openid profile",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
		CreatedAt:           time.Now(),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "public-client",
		ClientSecret: "", // public client has no secret
		Code:         "public-auth-code",
		RedirectURI:  "http://localhost:3000/callback",
		CodeVerifier: verifier,
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error for public client: %v", err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected access token to be non-empty")
	}
}

func TestAuthCode_PKCE_Plain_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "client-plain",
		Secret:       "secret",
		RedirectURIs: []string{"https://example.com/cb"},
		GrantTypes:   []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:                "plain-auth-code",
		ClientID:            "client-plain",
		UserID:              "user-plain",
		RedirectURI:         "https://example.com/cb",
		Scope:               "read",
		CodeChallenge:       "my-plain-verifier-string",
		CodeChallengeMethod: "plain",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
		CreatedAt:           time.Now(),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 0) // No refresh token (TTL=0)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-plain",
		ClientSecret: "secret",
		Code:         "plain-auth-code",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "my-plain-verifier-string",
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected access token")
	}
	if resp.RefreshToken != "" {
		t.Fatalf("expected no refresh token when refreshTTL is 0, got %s", resp.RefreshToken)
	}
}

func TestAuthCode_InvalidVerifier(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "client-pkce",
		Secret:       "secret",
		RedirectURIs: []string{"https://example.com/cb"},
		GrantTypes:   []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	verifier := "correct-verifier-string-1234567890"
	challenge := computeS256Challenge(verifier)

	code := &storage.AuthCode{
		Code:                "code-invalid-verifier",
		ClientID:            "client-pkce",
		UserID:              "user-1",
		RedirectURI:         "https://example.com/cb",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-pkce",
		ClientSecret: "secret",
		Code:         "code-invalid-verifier",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "wrong-verifier",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for wrong verifier, got %v", err)
	}
}

func TestAuthCode_MissingVerifierWhenRequired(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "client-pkce-2",
		Secret:       "secret",
		RedirectURIs: []string{"https://example.com/cb"},
		GrantTypes:   []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:                "code-missing-verifier",
		ClientID:            "client-pkce-2",
		UserID:              "user-1",
		RedirectURI:         "https://example.com/cb",
		CodeChallenge:       "some-challenge",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-pkce-2",
		ClientSecret: "secret",
		Code:         "code-missing-verifier",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "", // missing
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for missing verifier, got %v", err)
	}
}

func TestAuthCode_RedirectURIMismatch(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "client-uri",
		Secret:       "secret",
		RedirectURIs: []string{"https://example.com/cb1", "https://example.com/cb2"},
		GrantTypes:   []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:        "code-uri",
		ClientID:    "client-uri",
		UserID:      "user-1",
		RedirectURI: "https://example.com/cb1",
		ExpiresAt:   time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-uri",
		ClientSecret: "secret",
		Code:         "code-uri",
		RedirectURI:  "https://example.com/cb2", // mismatch
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for redirect_uri mismatch, got %v", err)
	}
}

func TestAuthCode_ClientMismatch(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client1 := &storage.Client{ID: "client-1", Secret: "secret", GrantTypes: []string{"authorization_code"}}
	client2 := &storage.Client{ID: "client-2", Secret: "secret", GrantTypes: []string{"authorization_code"}}
	_ = store.SaveClient(ctx, client1)
	_ = store.SaveClient(ctx, client2)

	code := &storage.AuthCode{
		Code:        "code-client-1",
		ClientID:    "client-1",
		UserID:      "user-1",
		RedirectURI: "https://example.com/cb",
		ExpiresAt:   time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-2", // client 2 trying to use client 1's code
		ClientSecret: "secret",
		Code:         "code-client-1",
		RedirectURI:  "https://example.com/cb",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for client mismatch, got %v", err)
	}
}

func TestAuthCode_ExpiredCode(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:        "code-expired",
		ClientID:    "client-1",
		UserID:      "user-1",
		RedirectURI: "https://example.com/cb",
		ExpiresAt:   time.Now().Add(-5 * time.Minute), // expired
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-1",
		ClientSecret: "secret",
		Code:         "code-expired",
		RedirectURI:  "https://example.com/cb",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for expired code, got %v", err)
	}
}

func TestAuthCode_InvalidClientCredentials(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"authorization_code"},
		IsPublic:   false,
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	// Missing code
	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-1",
		ClientSecret: "secret",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidRequest.Err {
		t.Fatalf("expected invalid_request error for missing code, got %v", err)
	}

	// Wrong client secret
	_, err = handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-1",
		ClientSecret: "wrong-secret",
		Code:         "some-code",
	})
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidClient.Err {
		t.Fatalf("expected invalid_client error for wrong secret, got %v", err)
	}
}

func TestAuthCode_PublicClientWithoutPKCE_Rejected(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:         "public-client",
		IsPublic:   true,
		GrantTypes: []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:                "code-no-pkce",
		ClientID:            "public-client",
		UserID:              "user-1",
		CodeChallenge:       "", // No PKCE challenge stored
		CodeChallengeMethod: "",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType: "authorization_code",
		ClientID:  "public-client",
		Code:      "code-no-pkce",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for public client without PKCE, got %v", err)
	}
}

func TestAuthCode_UnsupportedPKCEMethod(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:                "code-bad-method",
		ClientID:            "client-1",
		UserID:              "user-1",
		CodeChallenge:       "challenge",
		CodeChallengeMethod: "unsupported_method",
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-1",
		ClientSecret: "secret",
		Code:         "code-bad-method",
		CodeVerifier: "verifier",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for unsupported PKCE method, got %v", err)
	}
}

func TestAuthCode_UnauthorizedGrantType(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:         "client-1",
		Secret:     "secret",
		GrantTypes: []string{"client_credentials"}, // authorization_code not allowed
	}
	_ = store.SaveClient(ctx, client)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	_, err := handler.HandleToken(ctx, &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-1",
		ClientSecret: "secret",
		Code:         "some-code",
	})
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrUnauthorizedClient.Err {
		t.Fatalf("expected unauthorized_client error, got %v", err)
	}
}

func TestAuthCode_PKCE_DefaultPlain_WhenMethodOmitted_Success(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "client-default-plain",
		Secret:       "secret",
		RedirectURIs: []string{"https://example.com/cb"},
		GrantTypes:   []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:                "default-plain-code",
		ClientID:            "client-default-plain",
		UserID:              "user-default-plain",
		RedirectURI:         "https://example.com/cb",
		Scope:               "read",
		CodeChallenge:       "my-plain-verifier-12345",
		CodeChallengeMethod: "", // Omitted method -> defaults to "plain" per RFC 7636 §4.3
		ExpiresAt:           time.Now().Add(5 * time.Minute),
		CreatedAt:           time.Now(),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-default-plain",
		ClientSecret: "secret",
		Code:         "default-plain-code",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "my-plain-verifier-12345",
	}

	resp, err := handler.HandleToken(ctx, req)
	if err != nil {
		t.Fatalf("unexpected error when method is omitted: %v", err)
	}
	if resp.AccessToken == "" {
		t.Fatal("expected access token")
	}
}

func TestAuthCode_PKCE_DefaultPlain_WhenMethodOmitted_Mismatch(t *testing.T) {
	ctx := context.Background()
	store, tokenGen := setupAuthCodeTest()

	client := &storage.Client{
		ID:           "client-default-plain-2",
		Secret:       "secret",
		RedirectURIs: []string{"https://example.com/cb"},
		GrantTypes:   []string{"authorization_code"},
	}
	_ = store.SaveClient(ctx, client)

	code := &storage.AuthCode{
		Code:                "default-plain-code-2",
		ClientID:            "client-default-plain-2",
		UserID:              "user-default-plain-2",
		RedirectURI:         "https://example.com/cb",
		CodeChallenge:       "correct-plain-challenge",
		CodeChallengeMethod: "", // Omitted method -> defaults to "plain"
		ExpiresAt:           time.Now().Add(5 * time.Minute),
	}
	_ = store.SaveAuthCode(ctx, code)

	handler := grants.NewAuthorizationCode(store, tokenGen, 1*time.Hour, 24*time.Hour)

	req := &grants.TokenRequest{
		GrantType:    "authorization_code",
		ClientID:     "client-default-plain-2",
		ClientSecret: "secret",
		Code:         "default-plain-code-2",
		RedirectURI:  "https://example.com/cb",
		CodeVerifier: "wrong-plain-verifier",
	}

	_, err := handler.HandleToken(ctx, req)
	var oauthErr *goauth2.OAuthError
	if !errors.As(err, &oauthErr) || oauthErr.Err != goauth2.ErrInvalidGrant.Err {
		t.Fatalf("expected invalid_grant error for mismatched verifier when method omitted, got %v", err)
	}
}


