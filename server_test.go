package goauth2_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/grants"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/storage/memory"
	"github.com/itsmeabde/goauth2/token"
)

func setupTestServer(t *testing.T) (*goauth2.Server, storage.Store, *token.JWTEngine, *token.OpaqueEngine) {
	t.Helper()
	store := memory.NewStore()
	jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("test-secret-key-that-is-32-bytes!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	opaqueEngine := token.NewOpaqueEngine(32)

	cfg := goauth2.Config{
		Store:              store,
		TokenGenerator:     jwtEngine,
		TokenValidator:     jwtEngine,
		AccessTokenTTL:     15 * time.Minute,
		RefreshTokenTTL:    7 * 24 * time.Hour,
		AuthCodeTTL:        5 * time.Minute,
		RotateRefreshToken: true,
	}

	srv := goauth2.NewServer(cfg)
	return srv, store, jwtEngine, opaqueEngine
}

func TestContextHelpers(t *testing.T) {
	ctx := context.Background()

	// 1. Token Claims
	claims, ok := goauth2.GetClaimsFromContext(ctx)
	if ok || claims != nil {
		t.Errorf("expected no claims in empty context, got %+v", claims)
	}

	testClaims := &token.TokenClaims{
		ClientID: "client-123",
		UserID:   "user-456",
		Scope:    "read write",
	}

	ctxWithClaims := goauth2.WithClaims(ctx, testClaims)
	retrieved, ok := goauth2.GetClaimsFromContext(ctxWithClaims)
	if !ok || retrieved == nil {
		t.Fatalf("expected claims to be present in context")
	}
	if retrieved.ClientID != "client-123" || retrieved.UserID != "user-456" || retrieved.Scope != "read write" {
		t.Errorf("retrieved claims mismatch: %+v", retrieved)
	}

	// 2. User ID
	userID, ok := goauth2.GetUserIDFromContext(ctx)
	if ok || userID != "" {
		t.Errorf("expected no user ID in empty context, got %q", userID)
	}

	ctxWithUser := goauth2.WithUserID(ctx, "user-789")
	retrievedUser, ok := goauth2.GetUserIDFromContext(ctxWithUser)
	if !ok || retrievedUser != "user-789" {
		t.Errorf("expected user-789, got %q (ok=%v)", retrievedUser, ok)
	}
}

func TestValidateAuthorizeRequest(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)
	ctx := context.Background()

	client := &storage.Client{
		ID:            "confidential-client",
		Secret:        "secret",
		Name:          "Confidential App",
		RedirectURIs:  []string{"https://client.com/cb", "https://client.com/cb2"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"read", "write", "openid"},
		IsPublic:      false,
	}
	_ = store.SaveClient(ctx, client)

	publicClient := &storage.Client{
		ID:            "public-client",
		Name:          "Public SPA",
		RedirectURIs:  []string{"https://spa.com/callback"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"profile"},
		IsPublic:      true,
	}
	_ = store.SaveClient(ctx, publicClient)

	t.Run("missing client_id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?response_type=code", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for missing client_id")
		}
	})

	t.Run("invalid client_id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=unknown&response_type=code", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for unknown client")
		}
	})

	t.Run("invalid redirect_uri", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=confidential-client&response_type=code&redirect_uri=https://evil.com", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for unapproved redirect_uri")
		}
	})

	t.Run("missing redirect_uri when client has multiple", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=confidential-client&response_type=code", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error when redirect_uri is omitted and multiple exist")
		}
	})

	t.Run("default redirect_uri when client has single URI", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=public-client&response_type=code&code_challenge=xyz&code_challenge_method=S256", nil)
		authReq, err := srv.ValidateAuthorizeRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if authReq.RedirectURI != "https://spa.com/callback" {
			t.Errorf("expected default redirect_uri 'https://spa.com/callback', got %s", authReq.RedirectURI)
		}
	})

	t.Run("invalid response_type", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=confidential-client&redirect_uri=https://client.com/cb&response_type=token", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for unsupported response_type")
		}
	})

	t.Run("invalid scope", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=confidential-client&redirect_uri=https://client.com/cb&response_type=code&scope=admin", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for unauthorized scope")
		}
	})

	t.Run("public client missing code_challenge (PKCE required)", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=public-client&response_type=code", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for public client without PKCE")
		}
	})

	t.Run("invalid code_challenge_method", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=public-client&response_type=code&code_challenge=xyz&code_challenge_method=invalid", nil)
		_, err := srv.ValidateAuthorizeRequest(req)
		if err == nil {
			t.Fatal("expected error for invalid code_challenge_method")
		}
	})

	t.Run("valid confidential request with all fields", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=confidential-client&redirect_uri=https://client.com/cb&response_type=code&scope=read%20write&state=state123&code_challenge=ch123&code_challenge_method=S256", nil)
		authReq, err := srv.ValidateAuthorizeRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if authReq.ClientID != "confidential-client" {
			t.Errorf("expected client_id confidential-client, got %s", authReq.ClientID)
		}
		if authReq.RedirectURI != "https://client.com/cb" {
			t.Errorf("expected redirect_uri https://client.com/cb, got %s", authReq.RedirectURI)
		}
		if authReq.ResponseType != "code" {
			t.Errorf("expected response_type code, got %s", authReq.ResponseType)
		}
		if authReq.Scope != "read write" {
			t.Errorf("expected scope 'read write', got %s", authReq.Scope)
		}
		if authReq.State != "state123" {
			t.Errorf("expected state state123, got %s", authReq.State)
		}
		if authReq.CodeChallenge != "ch123" {
			t.Errorf("expected code_challenge ch123, got %s", authReq.CodeChallenge)
		}
		if authReq.CodeChallengeMethod != "S256" {
			t.Errorf("expected code_challenge_method S256, got %s", authReq.CodeChallengeMethod)
		}
	})
}

func TestFinishAuthorize(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)

	authReq := &goauth2.AuthorizeRequest{
		ClientID:            "client-1",
		RedirectURI:         "https://client.com/callback",
		ResponseType:        "code",
		Scope:               "read write",
		State:               "xyzState",
		CodeChallenge:       "challenge123",
		CodeChallengeMethod: "S256",
	}

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)

	err := srv.FinishAuthorize(w, r, authReq, "user-42", "read")
	if err != nil {
		t.Fatalf("FinishAuthorize failed: %v", err)
	}

	if w.Code != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", w.Code)
	}

	location := w.Header().Get("Location")
	if location == "" {
		t.Fatal("missing Location header in redirect")
	}

	parsedURL, err := url.Parse(location)
	if err != nil {
		t.Fatalf("failed to parse redirect URL: %v", err)
	}

	if parsedURL.Scheme != "https" || parsedURL.Host != "client.com" || parsedURL.Path != "/callback" {
		t.Errorf("redirect URL base mismatch: %s", location)
	}

	query := parsedURL.Query()
	code := query.Get("code")
	if code == "" {
		t.Errorf("missing code in redirect URL query: %s", location)
	}
	if query.Get("state") != "xyzState" {
		t.Errorf("expected state 'xyzState', got %s", query.Get("state"))
	}

	// Verify code was saved in store
	authCode, err := store.GetAndConsumeAuthCode(context.Background(), code)
	if err != nil {
		t.Fatalf("failed to retrieve and consume generated code: %v", err)
	}

	if authCode.ClientID != "client-1" || authCode.UserID != "user-42" || authCode.Scope != "read" {
		t.Errorf("stored auth code mismatch: %+v", authCode)
	}
	if authCode.CodeChallenge != "challenge123" || authCode.CodeChallengeMethod != "S256" {
		t.Errorf("stored PKCE challenge mismatch: %+v", authCode)
	}
}

func TestHandleAuthorize_WithContextUser(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)
	ctx := context.Background()

	client := &storage.Client{
		ID:           "test-client",
		RedirectURIs: []string{"https://app.com/callback"},
		Scopes:       []string{"profile"},
	}
	_ = store.SaveClient(ctx, client)

	t.Run("successful authorize with context user", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=test-client&redirect_uri=https://app.com/callback&response_type=code&state=st99", nil)
		req = req.WithContext(goauth2.WithUserID(req.Context(), "user-100"))
		rec := httptest.NewRecorder()

		srv.HandleAuthorize(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302 Found, got %d (body: %s)", rec.Code, rec.Body.String())
		}

		location := rec.Header().Get("Location")
		if !strings.Contains(location, "code=") || !strings.Contains(location, "state=st99") {
			t.Errorf("unexpected redirect location: %s", location)
		}
	})

	t.Run("invalid request returns RFC error JSON", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=nonexistent", nil)
		rec := httptest.NewRecorder()

		srv.HandleAuthorize(rec, req)

		if rec.Code != http.StatusUnauthorized && rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 or 401 error, got %d", rec.Code)
		}

		var body map[string]string
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("failed to decode json error response: %v", err)
		}
		if body["error"] == "" {
			t.Errorf("expected error field in JSON response: %+v", body)
		}
	})
}

func TestHandleToken(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)
	ctx := context.Background()

	client := &storage.Client{
		ID:           "m2m-client",
		Secret:       "m2m-secret",
		Name:         "Machine to Machine App",
		GrantTypes:   []string{"client_credentials"},
		Scopes:       []string{"service:read", "service:write"},
		IsPublic:     false,
	}
	_ = store.SaveClient(ctx, client)

	t.Run("invalid HTTP method GET", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/token", nil)
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("missing grant_type", func(t *testing.T) {
		form := url.Values{}
		form.Set("client_id", "m2m-client")
		form.Set("client_secret", "m2m-secret")
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("unsupported grant_type", func(t *testing.T) {
		form := url.Values{}
		form.Set("grant_type", "urn:custom:unsupported")
		form.Set("client_id", "m2m-client")
		form.Set("client_secret", "m2m-secret")
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", rec.Code)
		}

		var body map[string]string
		_ = json.NewDecoder(rec.Body).Decode(&body)
		if body["error"] != "unsupported_grant_type" {
			t.Errorf("expected unsupported_grant_type, got %s", body["error"])
		}
	})

	t.Run("successful client_credentials via POST body", func(t *testing.T) {
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", "m2m-client")
		form.Set("client_secret", "m2m-secret")
		form.Set("scope", "service:read")

		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
		}

		var resp grants.TokenResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if resp.AccessToken == "" {
			t.Errorf("expected non-empty access_token")
		}
		if resp.TokenType != "Bearer" {
			t.Errorf("expected TokenType Bearer, got %s", resp.TokenType)
		}
		if resp.Scope != "service:read" {
			t.Errorf("expected Scope 'service:read', got %s", resp.Scope)
		}
	})

	t.Run("successful client_credentials via HTTP Basic Auth", func(t *testing.T) {
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("scope", "service:read")

		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("m2m-client", "m2m-secret")

		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d (body: %s)", rec.Code, rec.Body.String())
		}

		var resp grants.TokenResponse
		if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}
		if resp.AccessToken == "" {
			t.Errorf("expected non-empty access_token")
		}
	})
}

func TestHandleIntrospect(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)
	ctx := context.Background()

	client := &storage.Client{
		ID:       "client-introspect",
		Secret:   "secret123",
		IsPublic: false,
	}
	_ = store.SaveClient(ctx, client)

	// Save active token
	activeToken := &storage.Token{
		AccessTokenID:   "active-access-token-123",
		RefreshToken:    "active-refresh-token-123",
		ClientID:        "client-introspect",
		UserID:          "user-introspect",
		Scope:           "read write",
		TokenType:       "Bearer",
		AccessExpiresAt: time.Now().Add(1 * time.Hour),
		IsRevoked:       false,
	}
	_ = store.SaveToken(ctx, activeToken)

	// Save revoked token
	revokedToken := &storage.Token{
		AccessTokenID:   "revoked-access-token-123",
		ClientID:        "client-introspect",
		UserID:          "user-introspect",
		Scope:           "read",
		TokenType:       "Bearer",
		AccessExpiresAt: time.Now().Add(1 * time.Hour),
		IsRevoked:       true,
	}
	_ = store.SaveToken(ctx, revokedToken)

	t.Run("non-POST method", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/introspect", nil)
		rec := httptest.NewRecorder()
		srv.HandleIntrospect(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("unauthenticated client rejected", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "active-access-token-123")
		req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleIntrospect(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for unauthenticated introspect, got %d", rec.Code)
		}
	})

	t.Run("missing token parameter", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-introspect", "secret123")
		rec := httptest.NewRecorder()
		srv.HandleIntrospect(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("active token introspection", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "active-access-token-123")
		req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-introspect", "secret123")
		rec := httptest.NewRecorder()
		srv.HandleIntrospect(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var body map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}

		if body["active"] != true {
			t.Errorf("expected active=true, got %+v", body["active"])
		}
		if body["client_id"] != "client-introspect" {
			t.Errorf("expected client_id 'client-introspect', got %+v", body["client_id"])
		}
		if body["sub"] != "user-introspect" {
			t.Errorf("expected sub 'user-introspect', got %+v", body["sub"])
		}
		if body["scope"] != "read write" {
			t.Errorf("expected scope 'read write', got %+v", body["scope"])
		}
	})

	t.Run("revoked token introspection", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "revoked-access-token-123")
		req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-introspect", "secret123")
		rec := httptest.NewRecorder()
		srv.HandleIntrospect(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var body map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}

		if body["active"] != false {
			t.Errorf("expected active=false for revoked token, got %+v", body["active"])
		}
	})

	t.Run("unknown token introspection", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "unknown-token-xyz")
		req := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-introspect", "secret123")
		rec := httptest.NewRecorder()
		srv.HandleIntrospect(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		var body map[string]any
		if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
			t.Fatalf("failed to decode response: %v", err)
		}

		if body["active"] != false {
			t.Errorf("expected active=false for unknown token, got %+v", body["active"])
		}
	})
}

func TestHandleRevoke(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)
	ctx := context.Background()

	client1 := &storage.Client{
		ID:       "client-1",
		Secret:   "client-1-secret",
		IsPublic: false,
	}
	_ = store.SaveClient(ctx, client1)

	client2 := &storage.Client{
		ID:       "client-2",
		Secret:   "client-2-secret",
		IsPublic: false,
	}
	_ = store.SaveClient(ctx, client2)

	// Save token belonging to client-1
	tokenRecord := &storage.Token{
		AccessTokenID:   "token-to-revoke",
		RefreshToken:    "refresh-to-revoke",
		ClientID:        "client-1",
		UserID:          "user-1",
		Scope:           "read",
		TokenType:       "Bearer",
		AccessExpiresAt: time.Now().Add(1 * time.Hour),
		IsRevoked:       false,
	}
	_ = store.SaveToken(ctx, tokenRecord)

	t.Run("non-POST method", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/revoke", nil)
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("unauthenticated client rejected", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "token-to-revoke")
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for unauthenticated revoke, got %d", rec.Code)
		}
	})

	t.Run("missing token parameter", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(""))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-1", "client-1-secret")
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("cross-client revocation denied per RFC 7009", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "token-to-revoke")
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-2", "client-2-secret")
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		// RFC 7009: 200 OK is returned so callers cannot probe token existence
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for cross-client revocation, got %d", rec.Code)
		}

		// Token must NOT be revoked
		tok, err := store.GetTokenByAccess(ctx, "token-to-revoke")
		if err != nil || tok.IsRevoked {
			t.Errorf("token should not have been revoked by client-2")
		}
	})

	t.Run("revoke existing access token", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "token-to-revoke")
		form.Set("token_type_hint", "access_token")
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-1", "client-1-secret")
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK, got %d", rec.Code)
		}

		tok, err := store.GetTokenByAccess(ctx, "token-to-revoke")
		if err != nil || !tok.IsRevoked {
			t.Errorf("expected token to be marked revoked in store")
		}
	})

	t.Run("revoke non-existent token succeeds per RFC 7009", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "non-existent-token")
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("client-1", "client-1-secret")
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 OK for non-existent token revocation, got %d", rec.Code)
		}
	})

	t.Run("revoke with bad client secret rejected", func(t *testing.T) {
		form := url.Values{}
		form.Set("token", "token-to-revoke")
		form.Set("client_id", "client-1")
		form.Set("client_secret", "wrong-secret")
		req := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleRevoke(rec, req)

		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for bad client secret, got %d", rec.Code)
		}
	})
}

func TestNewServer_Defaults(t *testing.T) {
	store := memory.NewStore()
	jwtEngine, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("test-secret-key-that-is-32-bytes!"),
	})

	// Pass 0 TTLs and nil TokenValidator (auto-inferred from TokenGenerator)
	cfg := goauth2.Config{
		Store:          store,
		TokenGenerator: jwtEngine,
	}

	srv := goauth2.NewServer(cfg)
	if srv == nil {
		t.Fatal("expected non-nil server")
	}
}

func TestHandleAuthorize_UserAuthenticator(t *testing.T) {
	store := memory.NewStore()
	jwtEngine, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("test-secret-key-that-is-32-bytes!"),
	})

	client := &storage.Client{
		ID:           "auth-client",
		RedirectURIs: []string{"https://app.com/cb"},
	}
	_ = store.SaveClient(context.Background(), client)

	t.Run("successful user authentication via callback", func(t *testing.T) {
		cfg := goauth2.Config{
			Store:          store,
			TokenGenerator: jwtEngine,
			UserAuthenticator: func(r *http.Request) (string, error) {
				return "authenticated-user-999", nil
			},
		}
		srv := goauth2.NewServer(cfg)

		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=auth-client&redirect_uri=https://app.com/cb&response_type=code", nil)
		rec := httptest.NewRecorder()
		srv.HandleAuthorize(rec, req)

		if rec.Code != http.StatusFound {
			t.Fatalf("expected 302 Found, got %d", rec.Code)
		}
	})

	t.Run("failed user authentication via callback", func(t *testing.T) {
		cfg := goauth2.Config{
			Store:          store,
			TokenGenerator: jwtEngine,
			UserAuthenticator: func(r *http.Request) (string, error) {
				return "", goauth2.ErrInvalidRequest.WithDescription("login failed")
			},
		}
		srv := goauth2.NewServer(cfg)

		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=auth-client&redirect_uri=https://app.com/cb&response_type=code", nil)
		rec := httptest.NewRecorder()
		srv.HandleAuthorize(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("missing user authentication", func(t *testing.T) {
		cfg := goauth2.Config{
			Store:          store,
			TokenGenerator: jwtEngine,
		}
		srv := goauth2.NewServer(cfg)

		req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=auth-client&redirect_uri=https://app.com/cb&response_type=code", nil)
		rec := httptest.NewRecorder()
		srv.HandleAuthorize(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request when user not logged in, got %d", rec.Code)
		}
	})
}

func TestFinishAuthorize_InvalidRequest(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)

	if err := srv.FinishAuthorize(w, r, nil, "user-1", ""); err == nil {
		t.Error("expected error for nil request")
	}

	if err := srv.FinishAuthorize(w, r, &goauth2.AuthorizeRequest{}, "user-1", ""); err == nil {
		t.Error("expected error for empty redirect_uri")
	}
}

func TestValidateAuthorizeRequest_NilStore(t *testing.T) {
	srv := goauth2.NewServer(goauth2.Config{})
	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=c1&response_type=code", nil)
	_, err := srv.ValidateAuthorizeRequest(req)
	if err == nil {
		t.Error("expected error when store is nil")
	}
}

func TestFullAuthCodeAndRefreshTokenFlow(t *testing.T) {
	srv, store, _, _ := setupTestServer(t)
	ctx := context.Background()

	client := &storage.Client{
		ID:           "full-client",
		Secret:       "full-secret",
		Name:         "Full Client App",
		RedirectURIs: []string{"https://myapp.com/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"read", "write"},
		IsPublic:     false,
	}
	_ = store.SaveClient(ctx, client)

	// Step 1: Validate authorize request & finish authorize
	authReq, err := srv.ValidateAuthorizeRequest(
		httptest.NewRequest(http.MethodGet, "/oauth/authorize?client_id=full-client&redirect_uri=https://myapp.com/callback&response_type=code&scope=read%20write&state=xyzState&code_challenge=test-challenge&code_challenge_method=plain", nil),
	)
	if err != nil {
		t.Fatalf("ValidateAuthorizeRequest failed: %v", err)
	}

	recAuth := httptest.NewRecorder()
	rAuth := httptest.NewRequest(http.MethodPost, "/oauth/authorize", nil)
	err = srv.FinishAuthorize(recAuth, rAuth, authReq, "user-42", "read")
	if err != nil {
		t.Fatalf("FinishAuthorize failed: %v", err)
	}

	redirectLocation := recAuth.Header().Get("Location")
	u, _ := url.Parse(redirectLocation)
	code := u.Query().Get("code")
	if code == "" {
		t.Fatal("missing auth code in redirect")
	}

	// Step 2: Exchange code for tokens via HandleToken
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", "full-client")
	form.Set("client_secret", "full-secret")
	form.Set("code", code)
	form.Set("redirect_uri", "https://myapp.com/callback")
	form.Set("code_verifier", "test-challenge")

	reqToken := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
	reqToken.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recToken := httptest.NewRecorder()
	srv.HandleToken(recToken, reqToken)

	if recToken.Code != http.StatusOK {
		t.Fatalf("HandleToken failed: %d (body: %s)", recToken.Code, recToken.Body.String())
	}

	var tokenResp grants.TokenResponse
	if err := json.NewDecoder(recToken.Body).Decode(&tokenResp); err != nil {
		t.Fatalf("failed to decode token response: %v", err)
	}

	if tokenResp.AccessToken == "" || tokenResp.RefreshToken == "" {
		t.Fatalf("expected both access and refresh tokens, got: %+v", tokenResp)
	}

	// Step 3: Introspect access token
	formIntrospect := url.Values{}
	formIntrospect.Set("token", tokenResp.AccessToken)
	reqIntro := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(formIntrospect.Encode()))
	reqIntro.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqIntro.SetBasicAuth("full-client", "full-secret")
	recIntro := httptest.NewRecorder()
	srv.HandleIntrospect(recIntro, reqIntro)

	var introResp goauth2.IntrospectionResponse
	_ = json.NewDecoder(recIntro.Body).Decode(&introResp)
	if !introResp.Active || introResp.ClientID != "full-client" {
		t.Errorf("expected active token introspection: %+v", introResp)
	}

	// Step 4: Refresh token
	formRefresh := url.Values{}
	formRefresh.Set("grant_type", "refresh_token")
	formRefresh.Set("client_id", "full-client")
	formRefresh.Set("client_secret", "full-secret")
	formRefresh.Set("refresh_token", tokenResp.RefreshToken)
	formRefresh.Set("scope", "read")

	reqRefresh := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(formRefresh.Encode()))
	reqRefresh.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recRefresh := httptest.NewRecorder()
	srv.HandleToken(recRefresh, reqRefresh)

	if recRefresh.Code != http.StatusOK {
		t.Fatalf("HandleToken refresh failed: %d (body: %s)", recRefresh.Code, recRefresh.Body.String())
	}

	var refreshedTokenResp grants.TokenResponse
	_ = json.NewDecoder(recRefresh.Body).Decode(&refreshedTokenResp)
	if refreshedTokenResp.AccessToken == "" {
		t.Fatal("expected new access token after refresh")
	}

	// Step 5: Revoke refreshed token
	formRevoke := url.Values{}
	formRevoke.Set("token", refreshedTokenResp.AccessToken)
	reqRevoke := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(formRevoke.Encode()))
	reqRevoke.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRevoke.SetBasicAuth("full-client", "full-secret")
	recRevoke := httptest.NewRecorder()
	srv.HandleRevoke(recRevoke, reqRevoke)

	if recRevoke.Code != http.StatusOK {
		t.Fatalf("expected 200 OK on revoke, got %d", recRevoke.Code)
	}

	// Step 6: Verify introspection reports inactive for revoked token
	formIntro2 := url.Values{}
	formIntro2.Set("token", refreshedTokenResp.AccessToken)
	reqIntro2 := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(formIntro2.Encode()))
	reqIntro2.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqIntro2.SetBasicAuth("full-client", "full-secret")
	recIntro2 := httptest.NewRecorder()
	srv.HandleIntrospect(recIntro2, reqIntro2)
	var introResp2 goauth2.IntrospectionResponse
	_ = json.NewDecoder(recIntro2.Body).Decode(&introResp2)
	if introResp2.Active {
		t.Errorf("expected inactive token after revocation, got active=true")
	}
}

func TestParsePostForm_Validation(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	t.Run("wrong HTTP method GET", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/oauth/token", nil)
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
	})

	t.Run("invalid Content-Type application/json", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(`{"grant_type":"client_credentials"}`))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "Content-Type must be application/x-www-form-urlencoded") {
			t.Errorf("expected Content-Type error description, got %s", rec.Body.String())
		}
	})

	t.Run("payload exceeding 1MB limit", func(t *testing.T) {
		largeVal := strings.Repeat("a", (1<<20)+1024)
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("large_field", largeVal)

		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Errorf("expected 400 Bad Request on oversized body, got %d", rec.Code)
		}
	})
}

func TestHandleToken_MultipleClientAuth(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	t.Run("basic auth and body client_secret rejected", func(t *testing.T) {
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("client_secret", "form-secret")
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("basic-client", "basic-secret")
		rec := httptest.NewRecorder()

		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "multiple client authentication methods used") {
			t.Errorf("expected 'multiple client authentication methods used', got %s", rec.Body.String())
		}
	})

	t.Run("basic auth and conflicting body client_id rejected", func(t *testing.T) {
		form := url.Values{}
		form.Set("grant_type", "client_credentials")
		form.Set("client_id", "different-client")
		req := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("basic-client", "basic-secret")
		rec := httptest.NewRecorder()

		srv.HandleToken(rec, req)

		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 Bad Request, got %d", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "multiple client credentials provided") {
			t.Errorf("expected 'multiple client credentials provided', got %s", rec.Body.String())
		}
	})
}

func TestHandleAuthorize_NoUserIdFallback(t *testing.T) {
	srv, store, _, _ := setupTestServer(t) // no UserAuthenticator configured

	_ = store.SaveClient(context.Background(), &storage.Client{
		ID:           "confidential-client",
		RedirectURIs: []string{"https://app.example.com/callback"},
		GrantTypes:   []string{"authorization_code"},
	})

	q := url.Values{}
	q.Set("response_type", "code")
	q.Set("client_id", "confidential-client")
	q.Set("redirect_uri", "https://app.example.com/callback")
	q.Set("user_id", "attacker-forged-user") // should NOT authenticate the user!

	req := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+q.Encode(), nil)
	rec := httptest.NewRecorder()

	srv.HandleAuthorize(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 when unauthenticated user provides user_id, got %d", rec.Code)
	}

	var errResp map[string]any
	if err := json.NewDecoder(rec.Body).Decode(&errResp); err == nil {
		if errResp["error"] != "invalid_request" {
			t.Errorf("expected error 'invalid_request', got %v", errResp["error"])
		}
		if errResp["error_description"] != "user authentication required" {
			t.Errorf("expected error_description 'user authentication required', got %v", errResp["error_description"])
		}
	}
}

