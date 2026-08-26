package goauth2_test

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/storage"
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
	"github.com/itsmeabde/goauth2/token"
)

func TestEndToEnd_FullOAuth2Lifecycle(t *testing.T) {
	ctx := context.Background()

	// 1. Initialize SQLite store + AutoMigrate
	db, err := sql.Open("sqlite", "file::memory:?cache=shared&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("failed to open sqlite database: %v", err)
	}
	defer db.Close()

	sqlStore, err := sqlstorage.New(db, sqlstorage.DialectSQLite)
	if err != nil {
		t.Fatalf("failed to create sql store: %v", err)
	}

	if err := sqlStore.AutoMigrate(ctx); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}

	// 2. Initialize JWT Engine and OAuth2 Server
	jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("super-secure-jwt-signing-secret-32b!"),
		Issuer:        "https://auth.example.com",
		Audience:      []string{"https://api.example.com"},
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	cfg := goauth2.Config{
		Store:              sqlStore,
		TokenGenerator:     jwtEngine,
		TokenValidator:     jwtEngine,
		AccessTokenTTL:     15 * time.Minute,
		RefreshTokenTTL:    7 * 24 * time.Hour,
		AuthCodeTTL:        5 * time.Minute,
		RotateRefreshToken: true,
	}
	srv := goauth2.NewServer(cfg)

	// 3. Register Public Client with PKCE
	client := &storage.Client{
		ID:            "spa-mobile-app",
		Name:          "Single Page Mobile App",
		RedirectURIs:  []string{"https://app.example.com/oauth/callback"},
		GrantTypes:    []string{"authorization_code", "refresh_token"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"read", "write", "profile", "email"},
		IsPublic:      true,
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
		UpdatedAt:     time.Now().UTC().Truncate(time.Second),
	}
	if err := sqlStore.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to register client: %v", err)
	}

	// 4. Authorization Step (PKCE S256)
	codeVerifier := "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	h := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(h[:])

	authURLVals := url.Values{}
	authURLVals.Set("client_id", "spa-mobile-app")
	authURLVals.Set("redirect_uri", "https://app.example.com/oauth/callback")
	authURLVals.Set("response_type", "code")
	authURLVals.Set("scope", "read profile")
	authURLVals.Set("state", "random-state-123")
	authURLVals.Set("code_challenge", codeChallenge)
	authURLVals.Set("code_challenge_method", "S256")

	authReq := httptest.NewRequest(http.MethodGet, "/oauth/authorize?"+authURLVals.Encode(), nil)
	validatedReq, err := srv.ValidateAuthorizeRequest(authReq)
	if err != nil {
		t.Fatalf("failed to validate authorize request: %v", err)
	}

	authRec := httptest.NewRecorder()
	err = srv.FinishAuthorize(authRec, authReq, validatedReq, "user-sub-42", validatedReq.Scope)
	if err != nil {
		t.Fatalf("failed to finish authorize: %v", err)
	}

	if authRec.Code != http.StatusFound {
		t.Fatalf("expected 302 Found, got %d", authRec.Code)
	}

	redirLocation := authRec.Header().Get("Location")
	if redirLocation == "" {
		t.Fatalf("expected Location header in authorize redirect")
	}

	redirectedURL, err := url.Parse(redirLocation)
	if err != nil {
		t.Fatalf("failed to parse redirect url: %v", err)
	}
	authCode := redirectedURL.Query().Get("code")
	if authCode == "" {
		t.Fatalf("expected authorization code in query, got none (query: %v)", redirectedURL.Query())
	}
	if redirectedURL.Query().Get("state") != "random-state-123" {
		t.Errorf("expected state random-state-123, got %s", redirectedURL.Query().Get("state"))
	}

	// 5. Exchange Authorization Code for Tokens via /oauth/token
	tokenForm := url.Values{}
	tokenForm.Set("grant_type", "authorization_code")
	tokenForm.Set("client_id", "spa-mobile-app")
	tokenForm.Set("code", authCode)
	tokenForm.Set("redirect_uri", "https://app.example.com/oauth/callback")
	tokenForm.Set("code_verifier", codeVerifier)

	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenRec := httptest.NewRecorder()

	srv.HandleToken(tokenRec, tokenReq)

	if tokenRec.Code != http.StatusOK {
		t.Fatalf("expected token endpoint status 200 OK, got %d: %s", tokenRec.Code, tokenRec.Body.String())
	}

	var tokenResp struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.NewDecoder(tokenRec.Body).Decode(&tokenResp); err != nil {
		t.Fatalf("failed to decode token response: %v", err)
	}

	if tokenResp.AccessToken == "" {
		t.Fatalf("expected access_token, got empty")
	}
	if tokenResp.RefreshToken == "" {
		t.Fatalf("expected refresh_token, got empty")
	}
	if tokenResp.TokenType != "Bearer" {
		t.Errorf("expected TokenType Bearer, got %s", tokenResp.TokenType)
	}
	if tokenResp.Scope != "read profile" {
		t.Errorf("expected Scope 'read profile', got %s", tokenResp.Scope)
	}

	// 6. Access Protected Resource with Bearer Token Middleware
	type UserInfoResponse struct {
		UserID string `json:"user_id"`
		Scope  string `json:"scope"`
	}

	userInfoHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := goauth2.GetClaimsFromContext(r.Context())
		if !ok || claims == nil {
			http.Error(w, "missing claims", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(UserInfoResponse{
			UserID: claims.UserID,
			Scope:  claims.Scope,
		})
	})

	protectedRoute := srv.RequireToken(srv.RequireScope("read")(userInfoHandler))

	// 6a. Valid Token -> 200 OK
	req := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
	req.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	w := httptest.NewRecorder()

	protectedRoute.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for protected route, got %d: %s", w.Code, w.Body.String())
	}

	var userInfo UserInfoResponse
	if err := json.NewDecoder(w.Body).Decode(&userInfo); err != nil {
		t.Fatalf("failed to decode userinfo: %v", err)
	}
	if userInfo.UserID != "user-sub-42" {
		t.Errorf("expected user_id user-sub-42, got %s", userInfo.UserID)
	}
	if userInfo.Scope != "read profile" {
		t.Errorf("expected scope 'read profile', got %s", userInfo.Scope)
	}

	// 6b. Route requiring scope "admin" -> 403 Forbidden
	adminRoute := srv.RequireToken(srv.RequireScope("admin")(userInfoHandler))
	reqAdmin := httptest.NewRequest(http.MethodGet, "/api/admin", nil)
	reqAdmin.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	wAdmin := httptest.NewRecorder()

	adminRoute.ServeHTTP(wAdmin, reqAdmin)

	if wAdmin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for missing admin scope, got %d", wAdmin.Code)
	}

	// 6c. Route without Authorization header -> 401 Unauthorized
	reqNoAuth := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
	wNoAuth := httptest.NewRecorder()

	protectedRoute.ServeHTTP(wNoAuth, reqNoAuth)

	if wNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for missing auth header, got %d", wNoAuth.Code)
	}

	// 7. Introspect Active Access Token via /oauth/introspect
	introspectForm := url.Values{}
	introspectForm.Set("token", tokenResp.AccessToken)
	introspectForm.Set("client_id", "spa-mobile-app")

	introspectReq := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(introspectForm.Encode()))
	introspectReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introspectRec := httptest.NewRecorder()

	srv.HandleIntrospect(introspectRec, introspectReq)

	if introspectRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from introspect, got %d: %s", introspectRec.Code, introspectRec.Body.String())
	}

	var introResp goauth2.IntrospectionResponse
	if err := json.NewDecoder(introspectRec.Body).Decode(&introResp); err != nil {
		t.Fatalf("failed to decode introspection response: %v", err)
	}
	if !introResp.Active {
		t.Errorf("expected access token to be active")
	}
	if introResp.Sub != "user-sub-42" {
		t.Errorf("expected sub user-sub-42, got %s", introResp.Sub)
	}
	if introResp.Scope != "read profile" {
		t.Errorf("expected scope 'read profile', got %s", introResp.Scope)
	}

	// 8. Refresh Token Exchange with Rotation via /oauth/token
	refreshForm := url.Values{}
	refreshForm.Set("grant_type", "refresh_token")
	refreshForm.Set("client_id", "spa-mobile-app")
	refreshForm.Set("refresh_token", tokenResp.RefreshToken)

	refreshReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(refreshForm.Encode()))
	refreshReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	refreshRec := httptest.NewRecorder()

	srv.HandleToken(refreshRec, refreshReq)

	if refreshRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from refresh, got %d: %s", refreshRec.Code, refreshRec.Body.String())
	}

	var refreshResp struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int64  `json:"expires_in"`
		RefreshToken string `json:"refresh_token"`
		Scope        string `json:"scope"`
	}
	if err := json.NewDecoder(refreshRec.Body).Decode(&refreshResp); err != nil {
		t.Fatalf("failed to decode refresh response: %v", err)
	}

	if refreshResp.AccessToken == "" || refreshResp.RefreshToken == "" {
		t.Fatalf("expected new access and refresh tokens")
	}
	if refreshResp.RefreshToken == tokenResp.RefreshToken {
		t.Errorf("expected rotated refresh token, got identical token")
	}

	// Verify old refresh token is revoked
	oldRefreshForm := url.Values{}
	oldRefreshForm.Set("grant_type", "refresh_token")
	oldRefreshForm.Set("client_id", "spa-mobile-app")
	oldRefreshForm.Set("refresh_token", tokenResp.RefreshToken)

	oldRefreshReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(oldRefreshForm.Encode()))
	oldRefreshReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	oldRefreshRec := httptest.NewRecorder()

	srv.HandleToken(oldRefreshRec, oldRefreshReq)

	if oldRefreshRec.Code != http.StatusBadRequest {
		t.Errorf("expected 400 Bad Request when replaying revoked refresh token, got %d", oldRefreshRec.Code)
	}

	// 9. Verify New Access Token Works with Protected Route
	reqNew := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
	reqNew.Header.Set("Authorization", "Bearer "+refreshResp.AccessToken)
	wNew := httptest.NewRecorder()

	protectedRoute.ServeHTTP(wNew, reqNew)

	if wNew.Code != http.StatusOK {
		t.Fatalf("expected 200 OK with new refreshed access token, got %d", wNew.Code)
	}

	// 10. Revoke New Access Token via /oauth/revoke
	revokeForm := url.Values{}
	revokeForm.Set("token", refreshResp.AccessToken)
	revokeForm.Set("client_id", "spa-mobile-app")

	revokeReq := httptest.NewRequest(http.MethodPost, "/oauth/revoke", strings.NewReader(revokeForm.Encode()))
	revokeReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	revokeRec := httptest.NewRecorder()

	srv.HandleRevoke(revokeRec, revokeReq)

	if revokeRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK from revoke, got %d: %s", revokeRec.Code, revokeRec.Body.String())
	}

	// 11. Introspect Revoked Token -> active: false
	introRevokedForm := url.Values{}
	introRevokedForm.Set("token", refreshResp.AccessToken)
	introRevokedForm.Set("client_id", "spa-mobile-app")

	introRevokedReq := httptest.NewRequest(http.MethodPost, "/oauth/introspect", strings.NewReader(introRevokedForm.Encode()))
	introRevokedReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	introRevokedRec := httptest.NewRecorder()

	srv.HandleIntrospect(introRevokedRec, introRevokedReq)

	var introRevokedResp goauth2.IntrospectionResponse
	if err := json.NewDecoder(introRevokedRec.Body).Decode(&introRevokedResp); err != nil {
		t.Fatalf("failed to decode revoked introspection response: %v", err)
	}
	if introRevokedResp.Active {
		t.Errorf("expected revoked token active to be false, got true")
	}

	// 12. Verify Revoked Token is Rejected by Protected Route Middleware -> 401 Unauthorized
	reqRevoked := httptest.NewRequest(http.MethodGet, "/api/userinfo", nil)
	reqRevoked.Header.Set("Authorization", "Bearer "+refreshResp.AccessToken)
	wRevoked := httptest.NewRecorder()

	protectedRoute.ServeHTTP(wRevoked, reqRevoked)

	if wRevoked.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 Unauthorized for revoked token on protected route, got %d", wRevoked.Code)
	}
}

func TestEndToEnd_ClientCredentialsFlow(t *testing.T) {
	ctx := context.Background()

	db, err := sql.Open("sqlite", "file::memory:?cache=shared&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("failed to open sqlite database: %v", err)
	}
	defer db.Close()

	sqlStore, err := sqlstorage.New(db, sqlstorage.DialectSQLite)
	if err != nil {
		t.Fatalf("failed to create sql store: %v", err)
	}
	if err := sqlStore.AutoMigrate(ctx); err != nil {
		t.Fatalf("failed to run migrations: %v", err)
	}

	jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("super-secure-jwt-signing-secret-32b!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	srv := goauth2.NewServer(goauth2.Config{
		Store:          sqlStore,
		TokenGenerator: jwtEngine,
		TokenValidator: jwtEngine,
		AccessTokenTTL: time.Hour,
	})

	// Register confidential client for client_credentials
	client := &storage.Client{
		ID:         "backend-service-client",
		Secret:     "super-secret-password-123",
		Name:       "Backend Service",
		GrantTypes: []string{"client_credentials"},
		Scopes:     []string{"system:metrics", "system:logs"},
		IsPublic:   false,
		CreatedAt:  time.Now().UTC().Truncate(time.Second),
		UpdatedAt:  time.Now().UTC().Truncate(time.Second),
	}
	if err := sqlStore.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to register client: %v", err)
	}

	// Request token via client_credentials
	tokenForm := url.Values{}
	tokenForm.Set("grant_type", "client_credentials")
	tokenForm.Set("scope", "system:metrics")

	tokenReq := httptest.NewRequest(http.MethodPost, "/oauth/token", strings.NewReader(tokenForm.Encode()))
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenReq.SetBasicAuth("backend-service-client", "super-secret-password-123")
	tokenRec := httptest.NewRecorder()

	srv.HandleToken(tokenRec, tokenReq)

	if tokenRec.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for client_credentials grant, got %d: %s", tokenRec.Code, tokenRec.Body.String())
	}

	var tokenResp struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Scope       string `json:"scope"`
	}
	if err := json.NewDecoder(tokenRec.Body).Decode(&tokenResp); err != nil {
		t.Fatalf("failed to decode token response: %v", err)
	}

	// Protected handler using server middleware helpers
	metricsHandler := srv.RequireTokenFunc(srv.RequireScopeFunc("system:metrics")(func(w http.ResponseWriter, r *http.Request) {
		claims, ok := goauth2.GetClaimsFromContext(r.Context())
		if !ok || claims == nil {
			http.Error(w, "missing claims", http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("metrics-data-ok"))
	}))

	req := httptest.NewRequest(http.MethodGet, "/internal/metrics", nil)
	req.Header.Set("Authorization", "Bearer "+tokenResp.AccessToken)
	w := httptest.NewRecorder()

	metricsHandler(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("expected 200 OK for metrics endpoint, got %d: %s", w.Code, w.Body.String())
	}
	if w.Body.String() != "metrics-data-ok" {
		t.Errorf("expected metrics-data-ok, got %q", w.Body.String())
	}
}

