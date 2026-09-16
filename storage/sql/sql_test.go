package sql_test

import (
	"context"
	"database/sql"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/itsmeabde/goauth2/storage"
	sqlstorage "github.com/itsmeabde/goauth2/storage/sql"
)

func setupTestDB(t *testing.T) (*sql.DB, *sqlstorage.SQLStore) {
	t.Helper()
	ctx := context.Background()

	// SQLite in-memory DB with shared cache so transactions and multiple connections see same tables
	db, err := sql.Open("sqlite", "file::memory:?cache=shared&_pragma=busy_timeout(5000)")
	if err != nil {
		t.Fatalf("failed to open sqlite: %v", err)
	}

	store, err := sqlstorage.New(db, sqlstorage.DialectSQLite)
	if err != nil {
		db.Close()
		t.Fatalf("failed to create sql store: %v", err)
	}

	if err := store.AutoMigrate(ctx); err != nil {
		db.Close()
		t.Fatalf("failed to auto migrate: %v", err)
	}

	return db, store
}

func TestSQLStore_SQLite(t *testing.T) {
	db, store := setupTestDB(t)
	defer db.Close()

	ctx := context.Background()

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
	if err != nil {
		t.Fatalf("failed to get client: %v", err)
	}
	if fetched.Name != "SQL App" || !fetched.IsPublic {
		t.Fatalf("unexpected client fetched: %+v", fetched)
	}
	if len(fetched.RedirectURIs) != 1 || fetched.RedirectURIs[0] != "https://app.com/cb" {
		t.Fatalf("unexpected redirect URIs: %v", fetched.RedirectURIs)
	}

	// Update existing client (Upsert)
	client.Name = "Updated SQL App"
	client.Scopes = []string{"profile", "email"}
	client.IsPublic = false
	if err := store.SaveClient(ctx, client); err != nil {
		t.Fatalf("failed to update client: %v", err)
	}
	updated, err := store.GetClient(ctx, "sql-client-1")
	if err != nil {
		t.Fatalf("failed to get updated client: %v", err)
	}
	if updated.Name != "Updated SQL App" || updated.IsPublic || len(updated.Scopes) != 2 {
		t.Fatalf("unexpected updated client: %+v", updated)
	}

	// Non-existent client
	_, err = store.GetClient(ctx, "non-existent")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound, got %v", err)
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

	// Single-use guarantee: second consumption returns ErrNotFound
	_, err = store.GetAndConsumeAuthCode(ctx, "code-abc")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound consuming consumed code, got %v", err)
	}

	// Expired auth code returns ErrExpired
	expiredCode := &storage.AuthCode{
		Code:        "code-expired",
		ClientID:    "sql-client-1",
		UserID:      "user-100",
		RedirectURI: "https://app.com/cb",
		ExpiresAt:   time.Now().UTC().Add(-1 * time.Minute),
		CreatedAt:   time.Now().UTC().Add(-2 * time.Minute),
	}
	if err := store.SaveAuthCode(ctx, expiredCode); err != nil {
		t.Fatalf("failed to save expired auth code: %v", err)
	}
	_, err = store.GetAndConsumeAuthCode(ctx, "code-expired")
	if err != storage.ErrExpired {
		t.Fatalf("expected ErrExpired, got %v", err)
	}

	// 3. Token Operations
	token := &storage.Token{
		AccessTokenID:    "access-tok-1",
		RefreshToken:     "refresh-tok-1",
		ClientID:         "sql-client-1",
		UserID:           "user-99",
		Scope:            "profile",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second),
		RefreshExpiresAt: time.Now().UTC().Add(24 * time.Hour).Truncate(time.Second),
		IsRevoked:        false,
		CreatedAt:        time.Now().UTC().Truncate(time.Second),
	}
	if err := store.SaveToken(ctx, token); err != nil {
		t.Fatalf("failed to save token: %v", err)
	}

	tokByAccess, err := store.GetTokenByAccess(ctx, "access-tok-1")
	if err != nil {
		t.Fatalf("failed to get token by access: %v", err)
	}
	if tokByAccess.UserID != "user-99" || tokByAccess.RefreshToken != "refresh-tok-1" {
		t.Fatalf("unexpected token by access: %+v", tokByAccess)
	}

	tokByRefresh, err := store.GetTokenByRefresh(ctx, "refresh-tok-1")
	if err != nil {
		t.Fatalf("failed to get token by refresh: %v", err)
	}
	if tokByRefresh.AccessTokenID != "access-tok-1" {
		t.Fatalf("unexpected token by refresh: %+v", tokByRefresh)
	}

	// Token update (Upsert)
	token.UserID = "user-updated"
	token.IsRevoked = true
	if err := store.SaveToken(ctx, token); err != nil {
		t.Fatalf("failed to update token: %v", err)
	}
	updatedTok, err := store.GetTokenByAccess(ctx, "access-tok-1")
	if err != nil {
		t.Fatalf("failed to get updated token: %v", err)
	}
	if updatedTok.UserID != "user-updated" || !updatedTok.IsRevoked {
		t.Fatalf("unexpected updated token: %+v", updatedTok)
	}

	// Token without refresh token
	tokenNoRefresh := &storage.Token{
		AccessTokenID:   "access-tok-no-ref",
		ClientID:        "sql-client-1",
		TokenType:       "Bearer",
		AccessExpiresAt: time.Now().UTC().Add(1 * time.Hour).Truncate(time.Second),
		CreatedAt:       time.Now().UTC().Truncate(time.Second),
	}
	if err := store.SaveToken(ctx, tokenNoRefresh); err != nil {
		t.Fatalf("failed to save token without refresh: %v", err)
	}
	fetchedNoRef, err := store.GetTokenByAccess(ctx, "access-tok-no-ref")
	if err != nil {
		t.Fatalf("failed to get token without refresh: %v", err)
	}
	if fetchedNoRef.RefreshToken != "" || !fetchedNoRef.RefreshExpiresAt.IsZero() {
		t.Fatalf("expected empty refresh token and zero refresh expiry: %+v", fetchedNoRef)
	}

	// Not found token lookups
	_, err = store.GetTokenByAccess(ctx, "non-existent-tok")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound for access token, got %v", err)
	}
	_, err = store.GetTokenByRefresh(ctx, "non-existent-ref")
	if err != storage.ErrNotFound {
		t.Fatalf("expected ErrNotFound for refresh token, got %v", err)
	}

	// Revoke Access Token
	if err := store.RevokeAccessToken(ctx, "access-tok-1"); err != nil {
		t.Fatalf("failed to revoke access token: %v", err)
	}
	revokedTok, err := store.GetTokenByAccess(ctx, "access-tok-1")
	if err != nil || !revokedTok.IsRevoked {
		t.Fatalf("expected token to be revoked")
	}

	// Revoke Refresh Token
	if err := store.RevokeRefreshToken(ctx, "refresh-tok-1"); err != nil {
		t.Fatalf("failed to revoke refresh token: %v", err)
	}
	revokedTok2, err := store.GetTokenByRefresh(ctx, "refresh-tok-1")
	if err != nil || !revokedTok2.IsRevoked {
		t.Fatalf("expected refresh token to be revoked")
	}
}

func TestSQLStore_AutoMigrateIdempotency(t *testing.T) {
	db, store := setupTestDB(t)
	defer db.Close()

	ctx := context.Background()

	// Calling AutoMigrate a second time should not error (IF NOT EXISTS clauses)
	if err := store.AutoMigrate(ctx); err != nil {
		t.Fatalf("expected second AutoMigrate to succeed, got %v", err)
	}
}

func TestSQLStore_DialectValidation(t *testing.T) {
	_, err := sqlstorage.New(nil, sqlstorage.DialectSQLite)
	if err == nil {
		t.Fatalf("expected error for nil db")
	}

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open sqlite: %v", err)
	}
	defer db.Close()

	_, err = sqlstorage.New(db, sqlstorage.Dialect("unsupported"))
	if err == nil {
		t.Fatalf("expected error for unsupported dialect")
	}

	// Verify valid dialect constructors
	pgStore, err := sqlstorage.New(db, sqlstorage.DialectPostgres)
	if err != nil || pgStore == nil {
		t.Fatalf("failed to create postgres store: %v", err)
	}

	mysqlStore, err := sqlstorage.New(db, sqlstorage.DialectMySQL)
	if err != nil || mysqlStore == nil {
		t.Fatalf("failed to create mysql store: %v", err)
	}
}

func TestSQLStore_EmbeddedMigrations(t *testing.T) {
	dialects := []sqlstorage.Dialect{
		sqlstorage.DialectPostgres,
		sqlstorage.DialectMySQL,
		sqlstorage.DialectSQLite,
	}

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatalf("failed to open sqlite: %v", err)
	}
	defer db.Close()

	for _, d := range dialects {
		store, err := sqlstorage.New(db, d)
		if err != nil {
			t.Fatalf("failed to create store for dialect %s: %v", d, err)
		}
		if store == nil {
			t.Fatalf("store is nil for dialect %s", d)
		}
	}
}

func TestSQLStore_ContextCancellation(t *testing.T) {
	db, store := setupTestDB(t)
	defer db.Close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if err := store.AutoMigrate(ctx); err != context.Canceled {
		t.Errorf("expected context.Canceled for AutoMigrate, got %v", err)
	}
	if err := store.SaveClient(ctx, &storage.Client{ID: "c1"}); err != context.Canceled {
		t.Errorf("expected context.Canceled for SaveClient, got %v", err)
	}
	if _, err := store.GetClient(ctx, "c1"); err != context.Canceled {
		t.Errorf("expected context.Canceled for GetClient, got %v", err)
	}
	if err := store.SaveAuthCode(ctx, &storage.AuthCode{Code: "ac1"}); err != context.Canceled {
		t.Errorf("expected context.Canceled for SaveAuthCode, got %v", err)
	}
	if _, err := store.GetAndConsumeAuthCode(ctx, "ac1"); err != context.Canceled {
		t.Errorf("expected context.Canceled for GetAndConsumeAuthCode, got %v", err)
	}
	if err := store.SaveToken(ctx, &storage.Token{AccessTokenID: "t1"}); err != context.Canceled {
		t.Errorf("expected context.Canceled for SaveToken, got %v", err)
	}
	if _, err := store.GetTokenByAccess(ctx, "t1"); err != context.Canceled {
		t.Errorf("expected context.Canceled for GetTokenByAccess, got %v", err)
	}
	if _, err := store.GetTokenByRefresh(ctx, "r1"); err != context.Canceled {
		t.Errorf("expected context.Canceled for GetTokenByRefresh, got %v", err)
	}
	if err := store.RevokeAccessToken(ctx, "t1"); err != context.Canceled {
		t.Errorf("expected context.Canceled for RevokeAccessToken, got %v", err)
	}
	if err := store.RevokeRefreshToken(ctx, "r1"); err != context.Canceled {
		t.Errorf("expected context.Canceled for RevokeRefreshToken, got %v", err)
	}
}

func TestSQLStore_ConcurrentAuthCodeConsumption(t *testing.T) {
	db, store := setupTestDB(t)
	defer db.Close()

	ctx := context.Background()
	code := &storage.AuthCode{
		Code:        "concurrent-code",
		ClientID:    "client-1",
		UserID:      "user-1",
		RedirectURI: "https://app.com/cb",
		ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
		CreatedAt:   time.Now().UTC(),
	}
	if err := store.SaveAuthCode(ctx, code); err != nil {
		t.Fatalf("failed to save auth code: %v", err)
	}

	const concurrency = 10
	var wg sync.WaitGroup
	wg.Add(concurrency)

	successCount := 0
	notFoundCount := 0
	var mu sync.Mutex

	for i := 0; i < concurrency; i++ {
		go func(id int) {
			defer wg.Done()
			consumed, err := store.GetAndConsumeAuthCode(ctx, "concurrent-code")
			mu.Lock()
			defer mu.Unlock()
			if err == nil && consumed != nil {
				successCount++
			} else if err == storage.ErrNotFound {
				notFoundCount++
			} else {
				t.Logf("goroutine %d got error: %v", id, err)
			}
		}(i)
	}

	wg.Wait()

	if successCount != 1 {
		t.Errorf("expected exactly 1 successful consumption, got %d", successCount)
	}
	if notFoundCount != concurrency-1 {
		t.Errorf("expected %d not found errors, got %d", concurrency-1, notFoundCount)
	}
}

func TestSplitSQLStatements(t *testing.T) {
	t.Run("basic statements", func(t *testing.T) {
		sql := "CREATE TABLE a (id INT); CREATE TABLE b (id INT);"
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != "CREATE TABLE a (id INT)" || stmts[1] != "CREATE TABLE b (id INT)" {
			t.Errorf("unexpected statements: %v", stmts)
		}
	})

	t.Run("semicolon in single-quoted string", func(t *testing.T) {
		sql := "INSERT INTO t (col) VALUES ('val;with;semicolons'); SELECT 1;"
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != "INSERT INTO t (col) VALUES ('val;with;semicolons')" {
			t.Errorf("unexpected statement 0: %q", stmts[0])
		}
		if stmts[1] != "SELECT 1" {
			t.Errorf("unexpected statement 1: %q", stmts[1])
		}
	})

	t.Run("escaped single quotes in string", func(t *testing.T) {
		sql := "INSERT INTO t (col) VALUES ('it''s;a;test'); INSERT INTO t2 VALUES ('another;''quote;test');"
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != "INSERT INTO t (col) VALUES ('it''s;a;test')" {
			t.Errorf("unexpected statement 0: %q", stmts[0])
		}
		if stmts[1] != "INSERT INTO t2 VALUES ('another;''quote;test')" {
			t.Errorf("unexpected statement 1: %q", stmts[1])
		}
	})

	t.Run("semicolon in double-quoted identifier", func(t *testing.T) {
		sql := `CREATE TABLE "my;table" (id INT); SELECT * FROM "my;table";`
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != `CREATE TABLE "my;table" (id INT)` {
			t.Errorf("unexpected statement 0: %q", stmts[0])
		}
	})

	t.Run("single-line comments with semicolons", func(t *testing.T) {
		sql := `
-- Line comment with ; semicolon
CREATE TABLE a (id INT);
-- Another comment; with semicolon
CREATE TABLE b (id INT);
`
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != "CREATE TABLE a (id INT)" {
			t.Errorf("unexpected statement 0: %q", stmts[0])
		}
		if stmts[1] != "CREATE TABLE b (id INT)" {
			t.Errorf("unexpected statement 1: %q", stmts[1])
		}
	})

	t.Run("block comments with semicolons", func(t *testing.T) {
		sql := `
/* Multi-line block comment
   with ; semicolons ; inside */
CREATE TABLE a (id INT);
/* Another comment; */ CREATE TABLE b (id INT);
`
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != "CREATE TABLE a (id INT)" {
			t.Errorf("unexpected statement 0: %q", stmts[0])
		}
		if stmts[1] != "CREATE TABLE b (id INT)" {
			t.Errorf("unexpected statement 1: %q", stmts[1])
		}
	})

	t.Run("empty statements, consecutive semicolons, whitespace", func(t *testing.T) {
		sql := ` ;;;   ;  CREATE TABLE a (id INT); ; ; `
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 1 {
			t.Fatalf("expected 1 statement, got %d: %v", len(stmts), stmts)
		}
		if stmts[0] != "CREATE TABLE a (id INT)" {
			t.Errorf("unexpected statement 0: %q", stmts[0])
		}
	})

	t.Run("statement without trailing semicolon", func(t *testing.T) {
		sql := "CREATE TABLE a (id INT); CREATE TABLE b (id INT)"
		stmts := sqlstorage.SplitSQLStatements(sql)
		if len(stmts) != 2 {
			t.Fatalf("expected 2 statements, got %d: %v", len(stmts), stmts)
		}
		if stmts[1] != "CREATE TABLE b (id INT)" {
			t.Errorf("unexpected statement 1: %q", stmts[1])
		}
	})
}

func TestSQLStore_CleanExpired(t *testing.T) {
	db, store := setupTestDB(t)
	defer db.Close()

	ctx := context.Background()

	// 1. Expired and valid auth codes
	_ = store.SaveAuthCode(ctx, &storage.AuthCode{
		Code:        "sql-code-exp",
		ClientID:    "c1",
		UserID:      "u1",
		RedirectURI: "https://app.com/cb",
		ExpiresAt:   time.Now().UTC().Add(-5 * time.Minute),
		CreatedAt:   time.Now().UTC().Add(-10 * time.Minute),
	})
	_ = store.SaveAuthCode(ctx, &storage.AuthCode{
		Code:        "sql-code-valid",
		ClientID:    "c1",
		UserID:      "u1",
		RedirectURI: "https://app.com/cb",
		ExpiresAt:   time.Now().UTC().Add(5 * time.Minute),
		CreatedAt:   time.Now().UTC(),
	})

	// 2. Expired and valid tokens
	_ = store.SaveToken(ctx, &storage.Token{
		AccessTokenID:    "sql-tok-exp",
		RefreshToken:     "sql-ref-exp",
		ClientID:         "c1",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().UTC().Add(-2 * time.Hour),
		RefreshExpiresAt: time.Now().UTC().Add(-1 * time.Hour),
		CreatedAt:        time.Now().UTC().Add(-3 * time.Hour),
	})
	_ = store.SaveToken(ctx, &storage.Token{
		AccessTokenID:    "sql-tok-valid",
		RefreshToken:     "sql-ref-valid",
		ClientID:         "c1",
		TokenType:        "Bearer",
		AccessExpiresAt:  time.Now().UTC().Add(1 * time.Hour),
		RefreshExpiresAt: time.Now().UTC().Add(24 * time.Hour),
		CreatedAt:        time.Now().UTC(),
	})

	purged, err := store.CleanExpired(ctx)
	if err != nil {
		t.Fatalf("CleanExpired failed: %v", err)
	}
	if purged != 2 {
		t.Errorf("expected 2 purged records, got %d", purged)
	}

	// Verify expired records gone
	if _, err := store.GetAndConsumeAuthCode(ctx, "sql-code-exp"); err != storage.ErrNotFound {
		t.Errorf("expected ErrNotFound for expired auth code, got %v", err)
	}
	if _, err := store.GetTokenByAccess(ctx, "sql-tok-exp"); err != storage.ErrNotFound {
		t.Errorf("expected ErrNotFound for expired token, got %v", err)
	}

	// Verify valid records intact
	if _, err := store.GetAndConsumeAuthCode(ctx, "sql-code-valid"); err != nil {
		t.Errorf("expected valid auth code to remain, got %v", err)
	}
	if _, err := store.GetTokenByAccess(ctx, "sql-tok-valid"); err != nil {
		t.Errorf("expected valid token to remain, got %v", err)
	}
}

