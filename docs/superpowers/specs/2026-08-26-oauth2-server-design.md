# OAuth2 Authorization Server (`goauth2`) Design Specification

**Date**: 2026-08-26  
**Status**: Approved  
**Author**: Antigravity & User  
**Target Package**: `github.com/itsmeabde/goauth2`  
**Go Version**: 1.22+

---

## 1. Overview & Goals

`goauth2` is a lightweight, modular, and RFC-compliant OAuth 2.0 / OAuth 2.1-aligned Authorization Server library for Go.

### Core Objectives:
1. **Developer Experience (DX)**: Zero complicated setup. Includes ready-to-use embedded SQL auto-migrations for PostgreSQL, MySQL, and SQLite.
2. **Modern Security Standard**: Native support for PKCE (RFC 7636) on Authorization Code Flow, Refresh Token Rotation, and RFC 6749 error compliance.
3. **Pluggable & Modular**: Decoupled grant handlers, token generators (JWT and Opaque), and storage backend interfaces.
4. **Standard Library Focused**: Router-agnostic (`net/http.Handler` based) without forced dependencies on third-party web frameworks.

---

## 2. Package Architecture & Layout

```
goauth2/
├── go.mod
├── server.go            # Central OAuth2 Server struct and HTTP handler entrypoints
├── config.go            # Server configuration options
├── errors.go            # Standard RFC 6749 OAuth2 error definitions and JSON serializers
├── context.go           # Context helpers for auth session and token claims
├── middleware.go        # HTTP middleware for protecting API resource endpoints
│
├── grants/              # Grant handlers
│   ├── grant.go         # GrantHandler interface & TokenRequest/TokenResponse structs
│   ├── auth_code.go     # Authorization Code Grant + PKCE (RFC 7636)
│   ├── client_cred.go   # Client Credentials Grant (M2M)
│   └── refresh_token.go # Refresh Token Grant with optional token rotation
│
├── token/               # Token generators and validators
│   ├── generator.go     # TokenGenerator and TokenValidator interfaces & TokenData
│   ├── jwt.go           # JWT engine (HMAC: HS256/384/512, RSA: RS256/384/512, ECDSA: ES256/384/512)
│   └── opaque.go        # High-entropy cryptographically secure random opaque token
│
└── storage/             # Persistence layer
    ├── store.go         # Interfaces: Store, ClientStore, AuthCodeStore, TokenStore
    ├── models.go        # Core entities: Client, AuthCode, Token
    ├── memory/          # In-memory store (for testing and local development)
    │   └── memory.go
    └── sql/             # Multi-dialect SQL store with auto-migration
        ├── sql.go       # SQL implementation of Store interface
        ├── dialect.go   # Dialect abstraction (PostgreSQL, MySQL, SQLite)
        └── migrations/  # Embedded SQL DDL scripts via //go:embed
            ├── postgres/001_initial.sql
            ├── mysql/001_initial.sql
            └── sqlite/001_initial.sql
```

---

## 3. Data Models & Storage Layer

### 3.1. Entities (`storage/models.go`)

- **`Client`**:
  - `ID` (string, PK): Unique client identifier.
  - `Secret` (string): Hashed client secret (supports bcrypt/crypto hashing).
  - `Name` (string): Human-readable client application name.
  - `RedirectURIs` ([]string): Allowed redirect URIs.
  - `GrantTypes` ([]string): Allowed grant types (e.g. `authorization_code`, `client_credentials`, `refresh_token`).
  - `ResponseTypes` ([]string): Allowed response types (e.g. `code`).
  - `Scopes` ([]string): Permitted scopes for this client.
  - `IsPublic` (bool): If `true`, client is treated as public (SPA/Mobile; requires PKCE, secret optional/omitted).
  - `CreatedAt`, `UpdatedAt` (time.Time).

- **`AuthCode`**:
  - `Code` (string, PK/Unique): Single-use authorization code (cryptographic random string).
  - `ClientID` (string): Linked client ID.
  - `UserID` (string): Authenticated resource owner ID.
  - `RedirectURI` (string): Exact redirect URI supplied during authorization request.
  - `Scope` (string): Authorized scope string.
  - `CodeChallenge` (string): PKCE challenge string.
  - `CodeChallengeMethod` (string): `S256` or `plain` (S256 enforced for public clients).
  - `ExpiresAt` (time.Time): Short TTL (default: 5-10 minutes).
  - `CreatedAt` (time.Time).

- **`Token`**:
  - `AccessTokenID` (string, PK/Unique): Identifier or hash of access token.
  - `RefreshToken` (string, Unique, nullable): Associated refresh token string or hash.
  - `ClientID` (string): Linked client ID.
  - `UserID` (string, nullable): Linked user ID (empty for client credentials).
  - `Scope` (string): Granted scope.
  - `TokenType` (string): `Bearer`.
  - `AccessExpiresAt` (time.Time): Access token expiration timestamp.
  - `RefreshExpiresAt` (time.Time, nullable): Refresh token expiration timestamp.
  - `IsRevoked` (bool): Immediate revocation flag.
  - `CreatedAt` (time.Time).

### 3.2. Storage Interfaces (`storage/store.go`)

```go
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

### 3.3. Embedded SQL Auto-Migration (`storage/sql`)

The `storage/sql` package embeds raw SQL scripts using Go's standard `embed.FS` and executes idempotent DDL:
- `DialectPostgres`: Uses `VARCHAR`, `TIMESTAMPTZ`, `BOOLEAN`, and optimized indexes.
- `DialectMySQL`: Uses `VARCHAR(255)`, `DATETIME(6)`, `TINYINT(1)`, `INDEX`.
- `DialectSQLite`: Uses `TEXT`, `INTEGER`, `DATETIME`.

Function signature:
```go
func New(db *sql.DB, dialect Dialect) (*SQLStore, error)
func (s *SQLStore) AutoMigrate(ctx context.Context) error
```

---

## 4. Token Generation & Verification

### 4.1. Token Interfaces (`token/generator.go`)

```go
type TokenData struct {
    ClientID     string
    UserID       string
    Scope        string
    ExpiresIn    time.Duration
    CustomClaims map[string]any
}

type TokenGenerator interface {
    GenerateAccessToken(ctx context.Context, data *TokenData) (token string, tokenID string, err error)
    GenerateRefreshToken(ctx context.Context, data *TokenData) (token string, err error)
}

type TokenValidator interface {
    ValidateAccessToken(ctx context.Context, tokenString string) (*TokenClaims, error)
}
```

### 4.2. JWT Engine (`token/jwt.go`)
- Supports `HS256`, `HS384`, `HS512`, `RS256`, `RS384`, `RS512`, `ES256`, `ES384`, `ES512`.
- Generates standard JWT claims: `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`, `scope`.
- Stateless verification for resource servers without DB lookup.

### 4.3. Opaque Engine (`token/opaque.go`)
- Generates high-entropy crypto-random strings (default 32 bytes hex/base64url).
- Relies on `TokenStore` for validation and revocation lookup.

---

## 5. Supported Grant Flows & Security

### 5.1. Authorization Code Grant with PKCE (RFC 7636)
- **Authorize Phase (`/oauth/authorize`)**:
  - Validates `client_id`, `redirect_uri`, `response_type=code`, `scope`, `state`.
  - Captures `code_challenge` and `code_challenge_method` (`S256` or `plain`). Required for public clients.
  - Generates single-use `AuthCode`.
- **Token Exchange Phase (`/oauth/token`)**:
  - Verifies client authentication (or confirms public client).
  - Validates `code_verifier` against challenge:
    - If `S256`: `BASE64URL(SHA256(code_verifier)) == code_challenge`
    - If `plain`: `code_verifier == code_challenge`
  - Atomically consumes authorization code (cannot be re-used).
  - Emits Access Token and Refresh Token.

### 5.2. Client Credentials Grant (RFC 6749 §4.4)
- Authenticates confidential client via HTTP Basic Auth header or POST form body.
- Issues Access Token with client's authorized scopes. No refresh token is issued.

### 5.3. Refresh Token Grant (RFC 6749 §6)
- Validates `refresh_token`, expiration, client match, and revocation status.
- Configurable **Refresh Token Rotation**: Issues a new refresh token and revokes the old refresh token to prevent replay attacks.

### 5.4. Token Introspection (RFC 7662) & Revocation (RFC 7009)
- **`/oauth/introspect`**: Returns `{ "active": true/false, "scope": "...", "client_id": "...", "sub": "...", "exp": ... }`.
- **`/oauth/revoke`**: Revokes access or refresh tokens upon client/user logout.

---

## 6. HTTP Server & Developer Experience (DX)

### 6.1. Server Struct & Handlers
```go
type Server struct {
    config Config
    store  storage.Store
    grants map[string]grants.GrantHandler
    token  token.TokenGenerator
}

func NewServer(cfg Config) *Server
func (s *Server) RegisterGrant(g grants.GrantHandler)
func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request)
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request)
func (s *Server) HandleIntrospect(w http.ResponseWriter, r *http.Request)
func (s *Server) HandleRevoke(w http.ResponseWriter, r *http.Request)
```

### 6.2. User Login & Consent Integration
Developers can use helper functions to integrate custom login/consent UI:
- `authReq, err := srv.ValidateAuthorizeRequest(r)`: Parses and validates authorization params.
- `srv.FinishAuthorize(w, r, authReq, userID, approvedScopes)`: Generates auth code and performs browser redirect back to client `redirect_uri`.

### 6.3. API Resource Protection Middleware
```go
func (s *Server) RequireToken(next http.Handler) http.Handler
func (s *Server) RequireScope(scopes ...string) func(http.Handler) http.Handler
func GetClaimsFromContext(ctx context.Context) (*token.TokenClaims, bool)
```

---

## 7. Error Handling (RFC 6749 Compliance)

Standardized OAuth2 JSON error response formats with corresponding HTTP status codes:
- `invalid_request` (400)
- `invalid_client` (401)
- `invalid_grant` (400)
- `unauthorized_client` (400)
- `unsupported_grant_type` (400)
- `invalid_scope` (400)
- `server_error` (500)

---

## 8. Verification & Testing Plan

1. **Unit Tests**:
   - `storage/memory` and `storage/sql` CRUD and atomic consumption test suites.
   - `token/jwt` and `token/opaque` signing, tampering, and expiration validation tests.
   - `grants/auth_code` PKCE computation (S256 & plain) and replay attack mitigation tests.
   - `grants/client_cred` & `grants/refresh_token` flow tests.
2. **Integration Tests**:
   - End-to-end OAuth2 handshake over HTTP with standard `httptest.Server`.
   - SQLite in-memory integration test verifying `AutoMigrate` and database-backed full authorization code flow.
