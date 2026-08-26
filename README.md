# goauth2

[![Go Reference](https://pkg.go.dev/badge/github.com/itsmeabde/goauth2.svg)](https://pkg.go.dev/github.com/itsmeabde/goauth2)
[![Go Report Card](https://goreportcard.com/badge/github.com/itsmeabde/goauth2)](https://goreportcard.com/report/github.com/itsmeabde/goauth2)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

`goauth2` is a lightweight, modular, and RFC-compliant OAuth 2.0 / OAuth 2.1-aligned Authorization Server toolkit for Go.

Built to be **standard-library focused**, **router-agnostic**, and **production-ready** with built-in embedded SQL migrations.

---

## ✨ Features

- **🛡️ Full RFC Compliance**:
  - **RFC 6749 (OAuth 2.0 Core)**: Authorization Code, Client Credentials, Refresh Token grant flows, and standard error handling.
  - **RFC 7636 (PKCE)**: Proof Key for Code Exchange with `S256` and `plain` methods (mandatory for public SPA / Mobile clients).
  - **RFC 7662 (Token Introspection)**: `/oauth/introspect` endpoint for active/inactive token validation.
  - **RFC 7009 (Token Revocation)**: `/oauth/revoke` endpoint to instantly invalidate access & refresh tokens.
  - **RFC 6750 (Bearer Token Usage)**: Standard API resource protection middleware with `WWW-Authenticate` header handling.
- **💾 Multi-Dialect SQL & Auto-Migrations**:
  - Ready-to-use embedded SQL migrations (`//go:embed`) supporting **PostgreSQL**, **MySQL**, and **SQLite**.
  - Thread-safe **In-Memory Store** for quick prototyping and testing.
  - Atomic single-use authorization code redemption with replay attack prevention.
- **🔑 Pluggable Token Engines**:
  - **JWT Engine**: Supports **HMAC** (`HS256`, `HS384`, `HS512`), **RSA** (`RS256`, `RS384`, `RS512`), and **ECDSA** (`ES256`, `ES384`, `ES512`) with PEM key loading and automatic public key derivation.
  - **Opaque Token Engine**: High-entropy cryptographically secure random string tokens.
- **🚀 Router Agnostic & Idiomatic Go**:
  - Handlers and middleware use standard `net/http.Handler` / `http.HandlerFunc`.
  - Seamlessly integrates with `http.ServeMux`, [Chi](https://github.com/go-chi/chi), [Gin](https://github.com/gin-gonic/gin), [Echo](https://github.com/labstack/echo), or [Fiber](https://github.com/gofiber/fiber).

---

## 📦 Installation

```bash
go get github.com/itsmeabde/goauth2
```

---

## 🚀 Quick Start

Here is a complete, working example using SQLite (with auto-migration) and RSA-signed JWTs:

```go
package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"log"
	"net/http"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/grants"
	"github.com/itsmeabde/goauth2/storage"
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
	"github.com/itsmeabde/goauth2/token"

	_ "modernc.org/sqlite" // or github.com/mattn/go-sqlite3
)

func main() {
	ctx := context.Background()

	// 1. Initialize SQLite Database and Auto-Migrate Tables
	db, err := sql.Open("sqlite", "oauth2.db")
	if err != nil {
		log.Fatalf("failed to open database: %v", err)
	}
	defer db.Close()

	store, err := sqlstorage.New(db, sqlstorage.DialectSQLite)
	if err != nil {
		log.Fatalf("failed to initialize store: %v", err)
	}
	if err := store.AutoMigrate(ctx); err != nil {
		log.Fatalf("failed to auto-migrate database: %v", err)
	}

	// 2. Generate RSA Key Pair for JWT signing
	privateKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.RS256,
		PrivateKey:    privateKey,
		PublicKey:     &privateKey.PublicKey,
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		log.Fatalf("failed to create jwt engine: %v", err)
	}

	// 3. Configure OAuth2 Server
	srv := goauth2.NewServer(goauth2.Config{
		Store:              store,
		TokenGenerator:     jwtEngine,
		TokenValidator:     jwtEngine,
		AccessTokenTTL:     1 * time.Hour,
		RefreshTokenTTL:    30 * 24 * time.Hour,
		RotateRefreshToken: true,
	})

	// 4. Register Supported Grants
	srv.RegisterGrant(grants.NewClientCredentials(store, jwtEngine, 1*time.Hour))
	srv.RegisterGrant(grants.NewAuthorizationCode(store, jwtEngine, 1*time.Hour, 30*24*time.Hour))
	srv.RegisterGrant(grants.NewRefreshToken(store, jwtEngine, 1*time.Hour, 30*24*time.Hour, true))

	// 5. Seed a Client
	_ = store.SaveClient(ctx, &storage.Client{
		ID:           "my-app",
		Secret:       "my-secret", // Will be verified with bcrypt or plain fallback
		Name:         "Demo Application",
		RedirectURIs: []string{"http://localhost:3000/callback"},
		GrantTypes:   []string{"authorization_code", "client_credentials", "refresh_token"},
		Scopes:       []string{"read:profile", "write:orders"},
		IsPublic:     false,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	})

	// 6. Setup HTTP Routes (Standard Go 1.22+ ServeMux)
	mux := http.NewServeMux()

	// OAuth2 Endpoints
	mux.HandleFunc("POST /oauth/token", srv.HandleToken)
	mux.HandleFunc("POST /oauth/introspect", srv.HandleIntrospect)
	mux.HandleFunc("POST /oauth/revoke", srv.HandleRevoke)

	// Custom Authorization & Consent Page Endpoint
	mux.HandleFunc("GET /oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		authReq, err := srv.ValidateAuthorizeRequest(r)
		if err != nil {
			goauth2.WriteError(w, err)
			return
		}

		// Example: Authenticate user session (e.g. from cookie or login form)
		userID := "user_12345"

		// Finish authorization and redirect back to client
		_ = srv.FinishAuthorize(w, r, authReq, userID, authReq.Scope)
	})

	// Protected Resource API Endpoint
	protectedAPI := srv.RequireToken(srv.RequireScope("read:profile")(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		claims, _ := goauth2.GetClaimsFromContext(r.Context())
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"message": "Hello, ` + claims.UserID + `!", "scope": "` + claims.Scope + `"}`))
	})))
	mux.Handle("GET /api/profile", protectedAPI)

	log.Println("OAuth2 Server listening on :8080...")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

---

## 📖 In-Depth Usage Guide

### 1. Storage Backends

`goauth2` provides built-in multi-dialect SQL support with embedded idempotent migrations:

#### PostgreSQL
```go
import (
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
	_ "github.com/lib/pq"
)

db, _ := sql.Open("postgres", "postgres://user:pass@localhost:5432/oauth2?sslmode=disable")
store, _ := sqlstorage.New(db, sqlstorage.DialectPostgres)
_ = store.AutoMigrate(ctx)
```

#### MySQL
```go
import (
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
	_ "github.com/go-sql-driver/mysql"
)

db, _ := sql.Open("mysql", "user:pass@tcp(localhost:3306)/oauth2?parseTime=true")
store, _ := sqlstorage.New(db, sqlstorage.DialectMySQL)
_ = store.AutoMigrate(ctx)
```

#### SQLite
```go
import (
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
	_ "modernc.org/sqlite"
)

db, _ := sql.Open("sqlite", "oauth2.db")
store, _ := sqlstorage.New(db, sqlstorage.DialectSQLite)
_ = store.AutoMigrate(ctx)
```

#### In-Memory (For Tests / Local Dev)
```go
import "github.com/itsmeabde/goauth2/storage/memory"

store := memory.NewStore()
```

---

### 2. Token Engines

#### JWT Engine (Stateless Verification)
You can configure HMAC, RSA, or ECDSA keys:

```go
// HMAC (HS256 / HS384 / HS512)
jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
    SigningMethod: token.HS256,
    SecretKey:     []byte("32-byte-secret-key-goes-here!"),
    Issuer:        "https://auth.example.com",
    Audience:      []string{"https://api.example.com"},
})

// Or RSA (RS256 / RS384 / RS512) with PEM bytes
jwtEngine, err := token.NewJWTEngine(token.JWTConfig{
    SigningMethod: token.RS256,
    PrivateKeyPEM: rsaPrivateKeyPEMBytes,
    Issuer:        "https://auth.example.com",
})
```

#### Opaque Token Engine
```go
import "github.com/itsmeabde/goauth2/token"

opaqueEngine := token.NewOpaqueEngine(32) // 32 bytes URL-safe random string
```

---

### 3. Grant Flows

#### Authorization Code with PKCE (RFC 7636)
Supports Single Page Applications (SPAs), Mobile apps, and traditional Web apps:
- `code_challenge_method`: `S256` (recommended) or `plain`.
- Mandatory for public clients (`IsPublic: true`).
- Single-use code enforcement guarantees codes cannot be replayed.

```go
srv.RegisterGrant(grants.NewAuthorizationCode(store, tokenEngine, 1*time.Hour, 30*24*time.Hour))
```

#### Client Credentials (M2M / Service-to-Service)
Authenticates confidential clients via `Authorization: Basic <base64(client_id:client_secret)>` or POST request body:

```go
srv.RegisterGrant(grants.NewClientCredentials(store, tokenEngine, 1*time.Hour))
```

#### Refresh Token with Token Rotation
Issues a new refresh token and revokes the old refresh token on every exchange:

```go
srv.RegisterGrant(grants.NewRefreshToken(
    store,
    tokenEngine,
    1*time.Hour,         // Access token TTL
    30*24*time.Hour,     // Refresh token TTL
    true,                // Enable refresh token rotation
))
```

---

### 4. Protecting API Endpoints

Use the included middleware to protect your API routes:

```go
// 1. Require a valid Bearer Token
router.Handle("/api/user", srv.RequireToken(userHandler))

// 2. Require specific scopes
router.Handle("/api/orders", srv.RequireToken(
    srv.RequireScope("read:orders", "write:orders")(ordersHandler),
))

// 3. Access token claims in your handler
func userHandler(w http.ResponseWriter, r *http.Request) {
    claims, ok := goauth2.GetClaimsFromContext(r.Context())
    if !ok {
        http.Error(w, "Unauthorized", http.StatusUnauthorized)
        return
    }

    userID := claims.UserID
    clientID := claims.ClientID
    scopes := claims.Scope
    // ...
}
```

---

### 5. Token Introspection (RFC 7662) & Revocation (RFC 7009)

#### Introspection Request
```http
POST /oauth/introspect
Authorization: Basic <base64(client_id:client_secret)>
Content-Type: application/x-www-form-urlencoded

token=eyJhbGciOiJSUzI1NiIs...
```

Response:
```json
{
  "active": true,
  "client_id": "my-app",
  "sub": "user_12345",
  "scope": "read:profile write:orders",
  "exp": 1756250000,
  "iat": 1756246400,
  "iss": "https://auth.example.com"
}
```

#### Revocation Request
```http
POST /oauth/revoke
Authorization: Basic <base64(client_id:client_secret)>
Content-Type: application/x-www-form-urlencoded

token=my-refresh-token&token_type_hint=refresh_token
```

---

## 🧪 Testing

Run the full test suite with race detector enabled:

```bash
go test -v -race ./...
```

---

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
