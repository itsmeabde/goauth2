# OAuth2 Authorization Server (`goauth2`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `goauth2`, a lightweight, modular, and RFC-compliant OAuth 2.0 / OAuth 2.1-aligned Authorization Server library in Go with embedded multi-dialect SQL auto-migrations.

**Architecture:** Layered modular engine decoupled into core HTTP server, pluggable grant handlers (`grants`), interchangeable token generators/validators (`token`), and multi-dialect SQL/In-Memory persistence (`storage`).

**Tech Stack:** Go 1.22+, `net/http`, `database/sql`, `golang-jwt/jwt/v5`, `golang.org/x/crypto/bcrypt`, `modernc.org/sqlite` (for pure Go SQLite tests).

## Global Constraints

- Go standard library focused: Router-agnostic `net/http.HandlerFunc` / `http.Handler` entrypoints.
- RFC Compliant: RFC 6749 (Core), RFC 7636 (PKCE), RFC 7662 (Introspection), RFC 7009 (Revocation).
- Zero mandatory external framework dependencies in the core engine.
- TDD required: All features must have unit tests with high test coverage.

---

### Task 1: Core Errors & RFC 6749 JSON Error Responses

**Files:**
- Create: `errors.go`
- Test: `errors_test.go`

**Interfaces:**
- Produces:
  - `type OAuthError struct { Err string, Description string, URI string, StatusCode int }`
  - Predefined errors: `ErrInvalidRequest`, `ErrInvalidClient`, `ErrInvalidGrant`, `ErrUnauthorizedClient`, `ErrUnsupportedGrantType`, `ErrInvalidScope`, `ErrServerError`
  - `func (e *OAuthError) Error() string`
  - `func (e *OAuthError) WriteJSON(w http.ResponseWriter)`
  - `func WriteError(w http.ResponseWriter, err error)`

- [ ] **Step 1: Write the failing test for RFC error responses**

```go
// errors_test.go
package goauth2_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/itsmeabde/goauth2"
)

func testOAuthErrorResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	err := goauth2.ErrInvalidRequest.WithDescription("missing client_id")
	goauth2.WriteError(rec, err)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", rec.Code)
	}

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["error"] != "invalid_request" {
		t.Errorf("expected error invalid_request, got %s", body["error"])
	}
	if body["error_description"] != "missing client_id" {
		t.Errorf("expected error_description 'missing client_id', got %s", body["error_description"])
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./...`
Expected: FAIL (types/functions not defined)

- [ ] **Step 3: Implement `errors.go`**

```go
// errors.go
package goauth2

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
)

type OAuthError struct {
	Err         string `json:"error"`
	Description string `json:"error_description,omitempty"`
	URI         string `json:"error_uri,omitempty"`
	StatusCode  int    `json:"-"`
}

func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Err, e.Description)
	}
	return e.Err
}

func (e *OAuthError) WithDescription(desc string) *OAuthError {
	return &OAuthError{
		Err:         e.Err,
		Description: desc,
		URI:         e.URI,
		StatusCode:  e.StatusCode,
	}
}

func (e *OAuthError) WriteJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(e.StatusCode)
	_ = json.NewEncoder(w).Encode(e)
}

var (
	ErrInvalidRequest          = &OAuthError{Err: "invalid_request", StatusCode: http.StatusBadRequest}
	ErrInvalidClient           = &OAuthError{Err: "invalid_client", StatusCode: http.StatusUnauthorized}
	ErrInvalidGrant            = &OAuthError{Err: "invalid_grant", StatusCode: http.StatusBadRequest}
	ErrUnauthorizedClient      = &OAuthError{Err: "unauthorized_client", StatusCode: http.StatusBadRequest}
	ErrUnsupportedGrantType    = &OAuthError{Err: "unsupported_grant_type", StatusCode: http.StatusBadRequest}
	ErrInvalidScope            = &OAuthError{Err: "invalid_scope", StatusCode: http.StatusBadRequest}
	ErrServerError             = &OAuthError{Err: "server_error", StatusCode: http.StatusInternalServerError}
)

func WriteError(w http.ResponseWriter, err error) {
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		oauthErr.WriteJSON(w)
		return
	}
	ErrServerError.WithDescription(err.Error()).WriteJSON(w)
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add errors.go errors_test.go
git commit -m "feat(core): add RFC 6749 compliant error types and JSON response helpers"
```

---

### Task 2: Storage Interfaces, Models & In-Memory Store

**Files:**
- Create: `storage/models.go`
- Create: `storage/store.go`
- Create: `storage/memory/memory.go`
- Test: `storage/memory/memory_test.go`

**Interfaces:**
- Produces:
  - `storage.Client`, `storage.AuthCode`, `storage.Token`
  - `storage.ClientStore`, `storage.AuthCodeStore`, `storage.TokenStore`, `storage.Store`
  - `memory.NewStore() *memory.MemoryStore`

- [ ] **Step 1: Write the failing test for In-Memory store operations**

```go
// storage/memory/memory_test.go
package memory_test

import (
	"context"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/storage/memory"
)

func TestMemoryStore(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()

	// 1. Client CRUD
	client := &storage.Client{
		ID:           "client-1",
		Secret:       "secret-hash",
		Name:         "Test App",
		RedirectURIs: []string{"https://example.com/callback"},
		GrantTypes:   []string{"authorization_code", "refresh_token"},
		Scopes:       []string{"read", "write"},
		IsPublic:     false,
		CreatedAt:    time.Now(),
		UpdatedAt:    time.Now(),
	}
	if err := store.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to save client: %v", err)
	}

	fetchedClient, err := store.GetClient(ctx, "client-1")
	if err != nil || fetchedClient.Name != "Test App" {
		t.Fatalf("failed to get client: %v", err)
	}

	// 2. AuthCode Single-Use Atomic Consumption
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

	consumed, err := store.GetAndConsumeAuthCode(ctx, "test-code-123")
	if err != nil || consumed.UserID != "user-1" {
		t.Fatalf("failed to consume auth code: %v", err)
	}

	// Second attempt should fail (single-use)
	_, err = store.GetAndConsumeAuthCode(ctx, "test-code-123")
	if err == nil {
		t.Fatalf("expected error on consuming already used code")
	}

	// 3. Token operations & Revocation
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

	tok, err := store.GetTokenByAccess(ctx, "access-token-1")
	if err != nil || tok.ClientID != "client-1" {
		t.Fatalf("failed to get token: %v", err)
	}

	if err := store.RevokeAccessToken(ctx, "access-token-1"); err != nil {
		t.Fatalf("failed to revoke access token: %v", err)
	}

	revokedTok, err := store.GetTokenByAccess(ctx, "access-token-1")
	if err != nil || !revokedTok.IsRevoked {
		t.Fatalf("expected token to be revoked")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./storage/...`
Expected: FAIL

- [ ] **Step 3: Implement `storage/models.go`, `storage/store.go`, and `storage/memory/memory.go`**

```go
// storage/models.go
package storage

import "time"

type Client struct {
	ID            string    `json:"id"`
	Secret        string    `json:"secret"`
	Name          string    `json:"name"`
	RedirectURIs  []string  `json:"redirect_uris"`
	GrantTypes    []string  `json:"grant_types"`
	ResponseTypes []string  `json:"response_types"`
	Scopes        []string  `json:"scopes"`
	IsPublic      bool      `json:"is_public"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type AuthCode struct {
	Code                string    `json:"code"`
	ClientID            string    `json:"client_id"`
	UserID              string    `json:"user_id"`
	RedirectURI         string    `json:"redirect_uri"`
	Scope               string    `json:"scope"`
	CodeChallenge       string    `json:"code_challenge"`
	CodeChallengeMethod string    `json:"code_challenge_method"`
	ExpiresAt           time.Time `json:"expires_at"`
	CreatedAt           time.Time `json:"created_at"`
}

type Token struct {
	AccessTokenID    string    `json:"access_token_id"`
	RefreshToken     string    `json:"refresh_token"`
	ClientID         string    `json:"client_id"`
	UserID           string    `json:"user_id"`
	Scope            string    `json:"scope"`
	TokenType        string    `json:"token_type"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at"`
	IsRevoked        bool      `json:"is_revoked"`
	CreatedAt        time.Time `json:"created_at"`
}
```

```go
// storage/store.go
package storage

import (
	"context"
	"errors"
)

var (
	ErrNotFound = errors.New("storage: entity not found")
	ErrExpired  = errors.New("storage: entity has expired")
)

type ClientStore interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
	SaveClient(ctx context.Context, client *Client) error
}

type AuthCodeStore interface {
	SaveAuthCode(ctx context.Context, code *AuthCode) error
	GetAndConsumeAuthCode(ctx context.Context, code string) (*AuthCode, error)
}

type TokenStore interface {
	SaveToken(ctx context.Context, token *Token) error
	GetTokenByAccess(ctx context.Context, accessTokenID string) (*Token, error)
	GetTokenByRefresh(ctx context.Context, refreshToken string) (*Token, error)
	RevokeAccessToken(ctx context.Context, accessTokenID string) error
	RevokeRefreshToken(ctx context.Context, refreshToken string) error
}

type Store interface {
	ClientStore
	AuthCodeStore
	TokenStore
}
```

```go
// storage/memory/memory.go
package memory

import (
	"context"
	"sync"
	"time"

	"github.com/itsmeabde/goauth2/storage"
)

type MemoryStore struct {
	mu        sync.RWMutex
	clients   map[string]*storage.Client
	authCodes map[string]*storage.AuthCode
	accessTok map[string]*storage.Token
	refreshTok map[string]*storage.Token
}

func NewStore() *MemoryStore {
	return &MemoryStore{
		clients:    make(map[string]*storage.Client),
		authCodes:  make(map[string]*storage.AuthCode),
		accessTok:  make(map[string]*storage.Token),
		refreshTok: make(map[string]*storage.Token),
	}
}

func (s *MemoryStore) SaveClient(ctx context.Context, client *storage.Client) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clients[client.ID] = client
	return nil
}

func (s *MemoryStore) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	client, ok := s.clients[clientID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return client, nil
}

func (s *MemoryStore) SaveAuthCode(ctx context.Context, code *storage.AuthCode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.authCodes[code.Code] = code
	return nil
}

func (s *MemoryStore) GetAndConsumeAuthCode(ctx context.Context, code string) (*storage.AuthCode, error) {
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

func (s *MemoryStore) SaveToken(ctx context.Context, token *storage.Token) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accessTok[token.AccessTokenID] = token
	if token.RefreshToken != "" {
		s.refreshTok[token.RefreshToken] = token
	}
	return nil
}

func (s *MemoryStore) GetTokenByAccess(ctx context.Context, accessTokenID string) (*storage.Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token, ok := s.accessTok[accessTokenID]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return token, nil
}

func (s *MemoryStore) GetTokenByRefresh(ctx context.Context, refreshToken string) (*storage.Token, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	token, ok := s.refreshTok[refreshToken]
	if !ok {
		return nil, storage.ErrNotFound
	}
	return token, nil
}

func (s *MemoryStore) RevokeAccessToken(ctx context.Context, accessTokenID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok, ok := s.accessTok[accessTokenID]; ok {
		tok.IsRevoked = true
	}
	return nil
}

func (s *MemoryStore) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok, ok := s.refreshTok[refreshToken]; ok {
		tok.IsRevoked = true
	}
	return nil
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./storage/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add storage/
git commit -m "feat(storage): implement storage interfaces, models and in-memory store"
```

---

### Task 3: Multi-Dialect SQL Store with Embedded Auto-Migration

**Files:**
- Create: `storage/sql/dialect.go`
- Create: `storage/sql/migrations/postgres/001_initial.sql`
- Create: `storage/sql/migrations/mysql/001_initial.sql`
- Create: `storage/sql/migrations/sqlite/001_initial.sql`
- Create: `storage/sql/sql.go`
- Test: `storage/sql/sql_test.go`

**Interfaces:**
- Produces:
  - `type Dialect string` (`DialectPostgres`, `DialectMySQL`, `DialectSQLite`)
  - `func New(db *sql.DB, dialect Dialect) (*SQLStore, error)`
  - `func (s *SQLStore) AutoMigrate(ctx context.Context) error`

- [ ] **Step 1: Write the failing test with SQLite in-memory database**

```go
// storage/sql/sql_test.go
package sqlstorage_test

import (
	"context"
	"database/sql"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/itsmeabde/goauth2/storage"
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
)

func TestSQLStore_SQLite(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open sqlite: %v", err)
	}
	defer db.Close()

	store, err := sqlstorage.New(db, sqlstorage.DialectSQLite)
	if err != nil {
		t.Fatalf("failed to create sql store: %v", err)
	}

	if err := store.AutoMigrate(ctx); err != nil {
		t.Fatalf("failed to auto migrate: %v", err)
	}

	// 1. Client CRUD
	client := &storage.Client{
		ID:            "sql-client-1",
		Secret:        "hash",
		Name:          "SQL App",
		RedirectURIs:  []string{"https://app.com/cb"},
		GrantTypes:    []string{"authorization_code"},
		ResponseTypes: []string{"code"},
		Scopes:        []string{"profile"},
		IsPublic:      true,
		CreatedAt:     time.Now().UTC().Truncate(time.Second),
		UpdatedAt:     time.Now().UTC().Truncate(time.Second),
	}
	if err := store.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to save client: %v", err)
	}

	fetched, err := store.GetClient(ctx, "sql-client-1")
	if err != nil || fetched.Name != "SQL App" || !fetched.IsPublic {
		t.Fatalf("failed to get client: %v", err)
	}

	// 2. AuthCode Atomic Consumption
	code := &storage.AuthCode{
		Code:                "code-abc",
		ClientID:            "sql-client-1",
		UserID:              "user-99",
		RedirectURI:         "https://app.com/cb",
		Scope:               "profile",
		CodeChallenge:       "ch",
		CodeChallengeMethod: "S256",
		ExpiresAt:           time.Now().UTC().Add(5 * time.Minute),
		CreatedAt:           time.Now().UTC(),
	}
	if err := store.SaveAuthCode(ctx, code); err != nil {
		t.Fatalf("failed to save auth code: %v", err)
	}

	consumed, err := store.GetAndConsumeAuthCode(ctx, "code-abc")
	if err != nil || consumed.UserID != "user-99" {
		t.Fatalf("failed to consume auth code: %v", err)
	}

	_, err = store.GetAndConsumeAuthCode(ctx, "code-abc")
	if err == nil {
		t.Fatalf("expected error consuming consumed code")
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./storage/sql/...`
Expected: FAIL

- [ ] **Step 3: Implement SQL DDL files and `storage/sql` package**

DDL Files with `//go:embed` embedding for Postgres, MySQL, and SQLite.
Implement `AutoMigrate(ctx)` executing the embedded SQL script.
Implement `ClientStore`, `AuthCodeStore`, and `TokenStore` queries with proper parameterized SQL (`$1` for Postgres, `?` for MySQL/SQLite).

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./storage/sql/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add storage/sql/
git commit -m "feat(storage/sql): implement multi-dialect SQL store and embedded auto-migrations"
```

---

### Task 4: Token Generation (JWT & Opaque)

**Files:**
- Create: `token/generator.go`
- Create: `token/opaque.go`
- Create: `token/jwt.go`
- Test: `token/opaque_test.go`
- Test: `token/jwt_test.go`

**Interfaces:**
- Produces:
  - `type TokenData struct { ClientID, UserID, Scope string, ExpiresIn time.Duration, CustomClaims map[string]any }`
  - `type TokenClaims struct { RegisteredClaims, ClientID, UserID, Scope string, CustomClaims map[string]any }`
  - `type TokenGenerator interface { GenerateAccessToken(ctx, data) (string, string, error); GenerateRefreshToken(ctx, data) (string, error) }`
  - `type TokenValidator interface { ValidateAccessToken(ctx, tokenStr) (*TokenClaims, error) }`
  - `func NewOpaqueEngine(byteLength int) *OpaqueEngine`
  - `func NewJWTEngine(cfg JWTConfig) (*JWTEngine, error)`

- [ ] **Step 1: Write the failing tests for JWT and Opaque token engines**

```go
// token/jwt_test.go
package token_test

import (
	"context"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2/token"
)

func TestJWTEngine_HMAC(t *testing.T) {
	engine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("super-secret-key-32-bytes-long!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	data := &token.TokenData{
		ClientID:  "client-1",
		UserID:    "user-1",
		Scope:     "read write",
		ExpiresIn: 1 * time.Hour,
	}

	tok, tokenID, err := engine.GenerateAccessToken(context.Background(), data)
	if err != nil || tok == "" || tokenID == "" {
		t.Fatalf("failed to generate jwt: %v", err)
	}

	claims, err := engine.ValidateAccessToken(context.Background(), tok)
	if err != nil {
		t.Fatalf("failed to validate jwt: %v", err)
	}

	if claims.ClientID != "client-1" || claims.UserID != "user-1" || claims.Scope != "read write" {
		t.Errorf("claims mismatch: %+v", claims)
	}
}
```

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./token/...`
Expected: FAIL

- [ ] **Step 3: Implement `token/generator.go`, `token/opaque.go`, and `token/jwt.go`**

Implement secure crypto-random generation in `opaque.go`.
Implement JWT signing & claims validation in `jwt.go` (supporting HMAC, RSA, ECDSA).

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./token/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add token/
git commit -m "feat(token): implement JWT and Opaque token generators and validators"
```

---

### Task 5: Grant Handlers (Auth Code + PKCE, Client Credentials, Refresh Token)

**Files:**
- Create: `grants/grant.go`
- Create: `grants/client_cred.go`
- Create: `grants/auth_code.go`
- Create: `grants/refresh_token.go`
- Test: `grants/client_cred_test.go`
- Test: `grants/auth_code_test.go`
- Test: `grants/refresh_token_test.go`

**Interfaces:**
- Produces:
  - `type TokenRequest struct { GrantType, ClientID, ClientSecret, Code, RedirectURI, CodeVerifier, RefreshToken, Scope string; RawForm url.Values; Context context.Context }`
  - `type TokenResponse struct { AccessToken, TokenType, RefreshToken, Scope string; ExpiresIn int64 }`
  - `type GrantHandler interface { GrantType() string; HandleToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error) }`
  - `grants.NewClientCredentials(store, tokenGen, accessTTL)`
  - `grants.NewAuthorizationCode(store, tokenGen, accessTTL, refreshTTL)`
  - `grants.NewRefreshToken(store, tokenGen, accessTTL, refreshTTL, rotateRefreshToken)`

- [ ] **Step 1: Write the failing tests for Auth Code with PKCE and Client Credentials**

Test:
1. Client Credentials issues token without refresh token.
2. Authorization code with PKCE (S256): valid verifier succeeds, invalid verifier fails with `invalid_grant`. Replay of code fails.
3. Refresh token flow rotates refresh token if rotation enabled.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./grants/...`
Expected: FAIL

- [ ] **Step 3: Implement grant handlers in `grants/`**

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./grants/...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add grants/
git commit -m "feat(grants): implement Authorization Code (PKCE), Client Credentials, and Refresh Token grants"
```

---

### Task 6: OAuth2 Server, Endpoints & Context Helpers

**Files:**
- Create: `config.go`
- Create: `context.go`
- Create: `server.go`
- Test: `server_test.go`

**Interfaces:**
- Produces:
  - `type Config struct { Store storage.Store; TokenGenerator token.TokenGenerator; TokenValidator token.TokenValidator; AccessTokenTTL time.Duration; RefreshTokenTTL time.Duration; RotateRefreshToken bool }`
  - `type Server struct`
  - `func NewServer(cfg Config) *Server`
  - `func (s *Server) RegisterGrant(g grants.GrantHandler)`
  - `func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request)`
  - `func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request)`
  - `func (s *Server) HandleIntrospect(w http.ResponseWriter, r *http.Request)`
  - `func (s *Server) HandleRevoke(w http.ResponseWriter, r *http.Request)`
  - `func (s *Server) ValidateAuthorizeRequest(r *http.Request) (*AuthorizeRequest, error)`
  - `func (s *Server) FinishAuthorize(w http.ResponseWriter, r *http.Request, req *AuthorizeRequest, userID string, approvedScopes string) error`

- [ ] **Step 1: Write the failing tests for HTTP Server endpoints**

- [ ] **Step 2: Run test to verify it fails**

Run: `go test ./...`
Expected: FAIL

- [ ] **Step 3: Implement `config.go`, `context.go`, and `server.go`**

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v .`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add config.go context.go server.go server_test.go
git commit -m "feat(core): implement central OAuth2 server, endpoints, and helpers"
```

---

### Task 7: Resource Server Middleware & End-to-End Integration Suite

**Files:**
- Create: `middleware.go`
- Test: `middleware_test.go`
- Test: `integration_test.go`

**Interfaces:**
- Produces:
  - `func (s *Server) RequireToken(next http.Handler) http.Handler`
  - `func (s *Server) RequireScope(scopes ...string) func(http.Handler) http.Handler`
  - `func GetClaimsFromContext(ctx context.Context) (*token.TokenClaims, bool)`

- [ ] **Step 1: Write full End-to-End Integration Test**

Full lifecycle test:
1. Setup SQLite database + AutoMigrate.
2. Register client with PKCE.
3. Validate `/oauth/authorize` params, finish authorize, receive auth code.
4. Exchange auth code + `code_verifier` for access + refresh token via `/oauth/token`.
5. Call protected `/api/userinfo` route with Bearer token.
6. Refresh token via `/oauth/token` grant_type=refresh_token.
7. Introspect token via `/oauth/introspect`.
8. Revoke token via `/oauth/revoke`.

- [ ] **Step 2: Run test to verify it fails**

Run: `go test -v ./...`
Expected: FAIL

- [ ] **Step 3: Implement `middleware.go`**

- [ ] **Step 4: Run test to verify it passes**

Run: `go test -v ./...`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add middleware.go middleware_test.go integration_test.go
git commit -m "feat(middleware): add protected resource middleware and comprehensive e2e integration suite"
```
