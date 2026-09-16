package goauth2_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/storage/memory"
	"github.com/itsmeabde/goauth2/token"
)

func TestMiddleware_BearerAuth_MissingHeader(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	protectedHandler := srv.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	w := httptest.NewRecorder()

	protectedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 Unauthorized, got %d", w.Code)
	}

	authHeader := w.Header().Get("WWW-Authenticate")
	if authHeader == "" || !strings.HasPrefix(authHeader, "Bearer") {
		t.Errorf("expected WWW-Authenticate header with Bearer, got %q", authHeader)
	}

	var errResp map[string]any
	if err := json.NewDecoder(w.Body).Decode(&errResp); err != nil {
		t.Fatalf("failed to decode json error response: %v", err)
	}
	if errResp["error"] != "invalid_token" && errResp["error"] != "invalid_request" {
		t.Errorf("expected error invalid_token or invalid_request, got %v", errResp["error"])
	}
}

func TestMiddleware_BearerAuth_MalformedHeader(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	protectedHandler := srv.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	malformedHeaders := []string{
		"Basic dXNlcjpwYXNz",
		"Bearer",
		"Bearer   ",
		"Token abcdef",
	}

	for _, headerVal := range malformedHeaders {
		req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
		req.Header.Set("Authorization", headerVal)
		w := httptest.NewRecorder()

		protectedHandler.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("for header %q, expected status 401, got %d", headerVal, w.Code)
		}

		authHeader := w.Header().Get("WWW-Authenticate")
		if !strings.Contains(authHeader, "Bearer") {
			t.Errorf("for header %q, expected WWW-Authenticate with Bearer, got %q", headerVal, authHeader)
		}
	}
}

func TestMiddleware_BearerAuth_InvalidSignatureOrMalformedToken(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	protectedHandler := srv.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer invalid.jwt.token.string")
	w := httptest.NewRecorder()

	protectedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 Unauthorized, got %d", w.Code)
	}

	authHeader := w.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, `error="invalid_token"`) {
		t.Errorf("expected WWW-Authenticate to contain invalid_token, got %q", authHeader)
	}
}

func TestMiddleware_BearerAuth_ExpiredToken(t *testing.T) {
	_, store, _, _ := setupTestServer(t)

	jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("test-secret-key-that-is-32-bytes!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	expiredToken, _, err := jwtEngine.GenerateAccessToken(context.Background(), &token.TokenData{
		ClientID:  "test-client",
		UserID:    "test-user",
		Scope:     "read",
		ExpiresIn: -1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("failed to generate expired token: %v", err)
	}

	srv := goauth2.NewServer(goauth2.Config{
		Store:          store,
		TokenValidator: jwtEngine,
	})

	protectedHandler := srv.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer "+expiredToken)
	w := httptest.NewRecorder()

	protectedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 Unauthorized, got %d", w.Code)
	}

	authHeader := w.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, `error="invalid_token"`) {
		t.Errorf("expected WWW-Authenticate to contain invalid_token, got %q", authHeader)
	}
}

func TestMiddleware_BearerAuth_RevokedToken(t *testing.T) {
	_, store, jwtEngine, _ := setupTestServer(t)

	accessToken, tokenID, err := jwtEngine.GenerateAccessToken(context.Background(), &token.TokenData{
		ClientID:  "test-client",
		UserID:    "test-user",
		Scope:     "read",
		ExpiresIn: 1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	// Save token in store as revoked
	err = store.SaveToken(context.Background(), &storage.Token{
		AccessTokenID:    tokenID,
		RefreshToken:     "ref-1",
		ClientID:         "test-client",
		UserID:           "test-user",
		Scope:            "read",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().UTC().Add(time.Hour),
		RefreshExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:        time.Now().UTC(),
		IsRevoked:        true,
	})
	if err != nil {
		t.Fatalf("failed to save token: %v", err)
	}

	srv := goauth2.NewServer(goauth2.Config{
		Store:          store,
		TokenValidator: jwtEngine,
	})

	protectedHandler := srv.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()

	protectedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401 Unauthorized for revoked token, got %d", w.Code)
	}

	authHeader := w.Header().Get("WWW-Authenticate")
	if !strings.Contains(authHeader, `error="invalid_token"`) {
		t.Errorf("expected WWW-Authenticate to contain invalid_token, got %q", authHeader)
	}
}

func TestMiddleware_BearerAuth_ValidToken_Success(t *testing.T) {
	_, store, jwtEngine, _ := setupTestServer(t)

	accessToken, tokenID, err := jwtEngine.GenerateAccessToken(context.Background(), &token.TokenData{
		ClientID:  "client-abc",
		UserID:    "user-123",
		Scope:     "profile email",
		ExpiresIn: 1 * time.Hour,
		CustomClaims: map[string]any{
			"tenant_id": "tenant-99",
		},
	})
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	// Save token in store
	err = store.SaveToken(context.Background(), &storage.Token{
		AccessTokenID:    tokenID,
		RefreshToken:     "ref-1",
		ClientID:         "client-abc",
		UserID:           "user-123",
		Scope:            "profile email",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().UTC().Add(time.Hour),
		RefreshExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:        time.Now().UTC(),
		IsRevoked:        false,
	})
	if err != nil {
		t.Fatalf("failed to save token: %v", err)
	}

	srv := goauth2.NewServer(goauth2.Config{
		Store:          store,
		TokenValidator: jwtEngine,
	})

	var extractedClaims *token.TokenClaims
	protectedHandler := srv.RequireToken(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := goauth2.GetClaimsFromContext(r.Context())
		if !ok || claims == nil {
			t.Errorf("expected claims in request context, got nil")
		}
		extractedClaims = claims
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer "+accessToken)
	w := httptest.NewRecorder()

	protectedHandler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200 OK, got %d", w.Code)
	}

	if extractedClaims == nil {
		t.Fatalf("claims were not extracted")
	}
	if extractedClaims.ClientID != "client-abc" {
		t.Errorf("expected client_id client-abc, got %s", extractedClaims.ClientID)
	}
	if extractedClaims.UserID != "user-123" {
		t.Errorf("expected user_id user-123, got %s", extractedClaims.UserID)
	}
	if extractedClaims.Scope != "profile email" {
		t.Errorf("expected scope 'profile email', got %s", extractedClaims.Scope)
	}
	if extractedClaims.CustomClaims["tenant_id"] != "tenant-99" {
		t.Errorf("expected custom claim tenant_id=tenant-99, got %v", extractedClaims.CustomClaims["tenant_id"])
	}
}

func TestMiddleware_BearerAuth_OpaqueToken_Success(t *testing.T) {
	store := memory.NewStore()

	err := store.SaveToken(context.Background(), &storage.Token{
		AccessTokenID:    "opaque-access-token-12345",
		RefreshToken:     "opaque-refresh-token-12345",
		ClientID:         "opaque-client",
		UserID:           "opaque-user",
		Scope:            "read write",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().UTC().Add(time.Hour),
		RefreshExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:        time.Now().UTC(),
		IsRevoked:        false,
	})
	if err != nil {
		t.Fatalf("failed to save token: %v", err)
	}

	// Standalone BearerAuth with nil validator and non-nil store
	bearerAuth := goauth2.BearerAuth(nil, store)

	var extractedClaims *token.TokenClaims
	handler := bearerAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := goauth2.GetClaimsFromContext(r.Context())
		if !ok || claims == nil {
			t.Errorf("expected claims in context, got nil")
		}
		extractedClaims = claims
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
	req.Header.Set("Authorization", "Bearer opaque-access-token-12345")
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", w.Code)
	}
	if extractedClaims == nil {
		t.Fatalf("expected claims to be extracted")
	}
	if extractedClaims.ClientID != "opaque-client" {
		t.Errorf("expected client_id opaque-client, got %s", extractedClaims.ClientID)
	}
	if extractedClaims.UserID != "opaque-user" {
		t.Errorf("expected user_id opaque-user, got %s", extractedClaims.UserID)
	}
	if extractedClaims.Scope != "read write" {
		t.Errorf("expected scope 'read write', got %s", extractedClaims.Scope)
	}
}

func TestMiddleware_RequireScope(t *testing.T) {
	srv, _, _, _ := setupTestServer(t)

	innerHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("authorized"))
	})

	t.Run("no claims in context", func(t *testing.T) {
		handler := srv.RequireScope("read")(innerHandler)
		req := httptest.NewRequest(http.MethodGet, "/api/resource", nil)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusUnauthorized {
			t.Errorf("expected 401 Unauthorized, got %d", w.Code)
		}
	})

	t.Run("single matching scope", func(t *testing.T) {
		handler := srv.RequireScope("read")(innerHandler)
		ctx := goauth2.WithClaims(context.Background(), &token.TokenClaims{
			ClientID: "c1",
			Scope:    "read write",
		})
		req := httptest.NewRequest(http.MethodGet, "/api/resource", nil).WithContext(ctx)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d", w.Code)
		}
	})

	t.Run("multiple required scopes all present", func(t *testing.T) {
		handler := goauth2.RequireScope("read", "write", "admin")(innerHandler)
		ctx := goauth2.WithClaims(context.Background(), &token.TokenClaims{
			ClientID: "c1",
			Scope:    "admin read write other",
		})
		req := httptest.NewRequest(http.MethodGet, "/api/resource", nil).WithContext(ctx)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d", w.Code)
		}
	})

	t.Run("insufficient scope returns 403", func(t *testing.T) {
		handler := srv.RequireScope("read", "admin")(innerHandler)
		ctx := goauth2.WithClaims(context.Background(), &token.TokenClaims{
			ClientID: "c1",
			Scope:    "read write",
		})
		req := httptest.NewRequest(http.MethodGet, "/api/resource", nil).WithContext(ctx)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden, got %d", w.Code)
		}

		authHeader := w.Header().Get("WWW-Authenticate")
		if !strings.Contains(authHeader, `error="insufficient_scope"`) {
			t.Errorf("expected WWW-Authenticate to contain insufficient_scope, got %q", authHeader)
		}
		if !strings.Contains(authHeader, `scope="read admin"`) {
			t.Errorf("expected WWW-Authenticate to specify scope, got %q", authHeader)
		}

		var errResp map[string]any
		if err := json.NewDecoder(w.Body).Decode(&errResp); err != nil {
			t.Fatalf("failed to decode json error response: %v", err)
		}
		if errResp["error"] != "insufficient_scope" {
			t.Errorf("expected error insufficient_scope, got %v", errResp["error"])
		}
	})

	t.Run("empty required scopes passes", func(t *testing.T) {
		handler := goauth2.RequireScope()(innerHandler)
		ctx := goauth2.WithClaims(context.Background(), &token.TokenClaims{
			ClientID: "c1",
			Scope:    "",
		})
		req := httptest.NewRequest(http.MethodGet, "/api/resource", nil).WithContext(ctx)
		w := httptest.NewRecorder()

		handler.ServeHTTP(w, req)

		if w.Code != http.StatusOK {
			t.Errorf("expected 200 OK, got %d", w.Code)
		}
	})
}

type errTokenStore struct{}

func (e *errTokenStore) SaveToken(ctx context.Context, token *storage.Token) error {
	return errors.New("db error")
}
func (e *errTokenStore) GetTokenByAccess(ctx context.Context, accessTokenID string) (*storage.Token, error) {
	return nil, errors.New("database down")
}
func (e *errTokenStore) GetTokenByRefresh(ctx context.Context, refreshToken string) (*storage.Token, error) {
	return nil, errors.New("database down")
}
func (e *errTokenStore) RevokeAccessToken(ctx context.Context, accessTokenID string) error {
	return errors.New("db error")
}
func (e *errTokenStore) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	return errors.New("db error")
}

func TestMiddleware_BearerAuth_StoreError_FailSecure(t *testing.T) {
	jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("test-secret-key-that-is-32-bytes!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	validJWT, _, err := jwtEngine.GenerateAccessToken(context.Background(), &token.TokenData{
		ClientID:  "test-client",
		UserID:    "test-user",
		Scope:     "read",
		ExpiresIn: 1 * time.Hour,
	})
	if err != nil {
		t.Fatalf("failed to generate access token: %v", err)
	}

	mockStore := &errTokenStore{}
	nextExecuted := false
	handler := goauth2.BearerAuth(jwtEngine, mockStore)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		nextExecuted = true
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/protected", nil)
	req.Header.Set("Authorization", "Bearer "+validJWT)
	w := httptest.NewRecorder()

	handler.ServeHTTP(w, req)

	if nextExecuted {
		t.Errorf("expected next handler NOT to be executed when store returns an internal error")
	}
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("expected 500 Internal Server Error (fail secure), got %d", w.Code)
	}

	var body map[string]string
	_ = json.NewDecoder(w.Body).Decode(&body)
	if body["error"] != "server_error" {
		t.Errorf("expected error 'server_error', got %s", body["error"])
	}
}
