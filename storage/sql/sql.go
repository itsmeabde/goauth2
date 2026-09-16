package sql

import (
	"context"
	"database/sql"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/itsmeabde/goauth2/storage"
)

//go:embed migrations/*/*.sql
var migrationFS embed.FS

// SQLStore implements storage.Store with multi-dialect SQL database support.
type SQLStore struct {
	db      *sql.DB
	dialect Dialect
}

var _ storage.Store = (*SQLStore)(nil)

// New creates and initializes a new SQLStore for the given db and dialect.
func New(db *sql.DB, dialect Dialect) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("storage/sql: db cannot be nil")
	}

	switch dialect {
	case DialectPostgres, DialectMySQL, DialectSQLite:
		return &SQLStore{
			db:      db,
			dialect: dialect,
		}, nil
	default:
		return nil, ErrUnsupportedDialect
	}
}

// AutoMigrate executes the embedded SQL migration for the configured dialect.
func (s *SQLStore) AutoMigrate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	var migrationFile string
	switch s.dialect {
	case DialectPostgres:
		migrationFile = "migrations/postgres/001_initial.sql"
	case DialectMySQL:
		migrationFile = "migrations/mysql/001_initial.sql"
	case DialectSQLite:
		migrationFile = "migrations/sqlite/001_initial.sql"
	default:
		return ErrUnsupportedDialect
	}

	content, err := migrationFS.ReadFile(migrationFile)
	if err != nil {
		return fmt.Errorf("storage/sql: failed to read migration file: %w", err)
	}

	statements := SplitSQLStatements(string(content))
	for _, stmt := range statements {
		if _, err := s.db.ExecContext(ctx, stmt); err != nil {
			return fmt.Errorf("storage/sql: failed to execute migration statement: %w", err)
		}
	}
	return nil
}

// SplitSQLStatements splits a multi-statement SQL script into individual executable statements.
// It properly parses SQL statements by ignoring comments (-- line comments and /* */ block comments)
// and semicolons enclosed within single-quoted string literals ('...') or double-quoted identifiers ("...").
func SplitSQLStatements(script string) []string {
	var statements []string
	var current strings.Builder

	inSingleQuote := false
	inDoubleQuote := false
	inLineComment := false
	inBlockComment := false

	runes := []rune(script)
	n := len(runes)

	for i := 0; i < n; i++ {
		r := runes[i]
		var next rune
		if i+1 < n {
			next = runes[i+1]
		}

		// Handle active line comment (-- ...)
		if inLineComment {
			if r == '\n' {
				inLineComment = false
				current.WriteRune(r)
			}
			continue
		}

		// Handle active block comment (/* ... */)
		if inBlockComment {
			if r == '*' && next == '/' {
				inBlockComment = false
				i++ // skip '/'
			}
			continue
		}

		// Check start of comments when not in a quoted string/identifier
		if !inSingleQuote && !inDoubleQuote {
			if r == '-' && next == '-' {
				inLineComment = true
				i++ // skip second '-'
				continue
			}
			if r == '/' && next == '*' {
				inBlockComment = true
				i++ // skip '*'
				continue
			}
		}

		// Handle single-quote string literal ('...')
		if inSingleQuote {
			if r == '\\' && next != 0 {
				current.WriteRune(r)
				current.WriteRune(next)
				i++
				continue
			}
			if r == '\'' {
				if next == '\'' {
					current.WriteRune(r)
					current.WriteRune(next)
					i++
					continue
				}
				inSingleQuote = false
			}
			current.WriteRune(r)
			continue
		}

		// Handle double-quote identifier ("...")
		if inDoubleQuote {
			if r == '\\' && next != 0 {
				current.WriteRune(r)
				current.WriteRune(next)
				i++
				continue
			}
			if r == '"' {
				if next == '"' {
					current.WriteRune(r)
					current.WriteRune(next)
					i++
					continue
				}
				inDoubleQuote = false
			}
			current.WriteRune(r)
			continue
		}

		// Outside quotes and comments:
		if r == '\'' {
			inSingleQuote = true
			current.WriteRune(r)
			continue
		}
		if r == '"' {
			inDoubleQuote = true
			current.WriteRune(r)
			continue
		}
		if r == ';' {
			stmt := strings.TrimSpace(current.String())
			if stmt != "" {
				statements = append(statements, stmt)
			}
			current.Reset()
			continue
		}

		current.WriteRune(r)
	}

	stmt := strings.TrimSpace(current.String())
	if stmt != "" {
		statements = append(statements, stmt)
	}

	return statements
}

// SaveClient stores or updates an OAuth 2.0 client.
func (s *SQLStore) SaveClient(ctx context.Context, client *storage.Client) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	redirectURIsJSON, err := json.Marshal(client.RedirectURIs)
	if err != nil {
		return fmt.Errorf("storage/sql: marshal redirect_uris: %w", err)
	}
	grantTypesJSON, err := json.Marshal(client.GrantTypes)
	if err != nil {
		return fmt.Errorf("storage/sql: marshal grant_types: %w", err)
	}
	responseTypesJSON, err := json.Marshal(client.ResponseTypes)
	if err != nil {
		return fmt.Errorf("storage/sql: marshal response_types: %w", err)
	}
	scopesJSON, err := json.Marshal(client.Scopes)
	if err != nil {
		return fmt.Errorf("storage/sql: marshal scopes: %w", err)
	}

	var query string
	switch s.dialect {
	case DialectPostgres:
		query = `INSERT INTO oauth2_clients (id, secret, name, redirect_uris, grant_types, response_types, scopes, is_public, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (id) DO UPDATE SET
				secret = EXCLUDED.secret,
				name = EXCLUDED.name,
				redirect_uris = EXCLUDED.redirect_uris,
				grant_types = EXCLUDED.grant_types,
				response_types = EXCLUDED.response_types,
				scopes = EXCLUDED.scopes,
				is_public = EXCLUDED.is_public,
				updated_at = EXCLUDED.updated_at`
	case DialectSQLite:
		query = `INSERT INTO oauth2_clients (id, secret, name, redirect_uris, grant_types, response_types, scopes, is_public, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (id) DO UPDATE SET
				secret = excluded.secret,
				name = excluded.name,
				redirect_uris = excluded.redirect_uris,
				grant_types = excluded.grant_types,
				response_types = excluded.response_types,
				scopes = excluded.scopes,
				is_public = excluded.is_public,
				updated_at = excluded.updated_at`
	case DialectMySQL:
		query = `INSERT INTO oauth2_clients (id, secret, name, redirect_uris, grant_types, response_types, scopes, is_public, created_at, updated_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				secret = VALUES(secret),
				name = VALUES(name),
				redirect_uris = VALUES(redirect_uris),
				grant_types = VALUES(grant_types),
				response_types = VALUES(response_types),
				scopes = VALUES(scopes),
				is_public = VALUES(is_public),
				updated_at = VALUES(updated_at)`
	}

	_, err = s.db.ExecContext(ctx, query,
		client.ID,
		client.Secret,
		client.Name,
		string(redirectURIsJSON),
		string(grantTypesJSON),
		string(responseTypesJSON),
		string(scopesJSON),
		client.IsPublic,
		client.CreatedAt,
		client.UpdatedAt,
	)
	return err
}

// GetClient retrieves an OAuth 2.0 client by ID.
func (s *SQLStore) GetClient(ctx context.Context, clientID string) (*storage.Client, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	query := "SELECT id, secret, name, redirect_uris, grant_types, response_types, scopes, is_public, created_at, updated_at FROM oauth2_clients WHERE id = ?"
	if s.dialect == DialectPostgres {
		query = "SELECT id, secret, name, redirect_uris, grant_types, response_types, scopes, is_public, created_at, updated_at FROM oauth2_clients WHERE id = $1"
	}

	var client storage.Client
	var redirectURIsJSON, grantTypesJSON, responseTypesJSON, scopesJSON string

	err := s.db.QueryRowContext(ctx, query, clientID).Scan(
		&client.ID,
		&client.Secret,
		&client.Name,
		&redirectURIsJSON,
		&grantTypesJSON,
		&responseTypesJSON,
		&scopesJSON,
		&client.IsPublic,
		&client.CreatedAt,
		&client.UpdatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}

	if err := json.Unmarshal([]byte(redirectURIsJSON), &client.RedirectURIs); err != nil || client.RedirectURIs == nil {
		client.RedirectURIs = []string{}
	}
	if err := json.Unmarshal([]byte(grantTypesJSON), &client.GrantTypes); err != nil || client.GrantTypes == nil {
		client.GrantTypes = []string{}
	}
	if err := json.Unmarshal([]byte(responseTypesJSON), &client.ResponseTypes); err != nil || client.ResponseTypes == nil {
		client.ResponseTypes = []string{}
	}
	if err := json.Unmarshal([]byte(scopesJSON), &client.Scopes); err != nil || client.Scopes == nil {
		client.Scopes = []string{}
	}

	return &client, nil
}

// SaveAuthCode stores or updates an authorization code.
func (s *SQLStore) SaveAuthCode(ctx context.Context, code *storage.AuthCode) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	var query string
	switch s.dialect {
	case DialectPostgres:
		query = `INSERT INTO oauth2_auth_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
			ON CONFLICT (code) DO UPDATE SET
				client_id = EXCLUDED.client_id,
				user_id = EXCLUDED.user_id,
				redirect_uri = EXCLUDED.redirect_uri,
				scope = EXCLUDED.scope,
				code_challenge = EXCLUDED.code_challenge,
				code_challenge_method = EXCLUDED.code_challenge_method,
				expires_at = EXCLUDED.expires_at`
	case DialectSQLite:
		query = `INSERT INTO oauth2_auth_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (code) DO UPDATE SET
				client_id = excluded.client_id,
				user_id = excluded.user_id,
				redirect_uri = excluded.redirect_uri,
				scope = excluded.scope,
				code_challenge = excluded.code_challenge,
				code_challenge_method = excluded.code_challenge_method,
				expires_at = excluded.expires_at`
	case DialectMySQL:
		query = `INSERT INTO oauth2_auth_codes (code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				client_id = VALUES(client_id),
				user_id = VALUES(user_id),
				redirect_uri = VALUES(redirect_uri),
				scope = VALUES(scope),
				code_challenge = VALUES(code_challenge),
				code_challenge_method = VALUES(code_challenge_method),
				expires_at = VALUES(expires_at)`
	}

	_, err := s.db.ExecContext(ctx, query,
		code.Code,
		code.ClientID,
		code.UserID,
		code.RedirectURI,
		code.Scope,
		code.CodeChallenge,
		code.CodeChallengeMethod,
		code.ExpiresAt,
		code.CreatedAt,
	)
	return err
}

// GetAndConsumeAuthCode retrieves and atomically deletes an authorization code.
// Returns storage.ErrNotFound if not found, or storage.ErrExpired if the code has expired.
func (s *SQLStore) GetAndConsumeAuthCode(ctx context.Context, code string) (*storage.AuthCode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var selectQuery string
	switch s.dialect {
	case DialectPostgres:
		selectQuery = "SELECT code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, created_at FROM oauth2_auth_codes WHERE code = $1 FOR UPDATE"
	case DialectMySQL:
		selectQuery = "SELECT code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, created_at FROM oauth2_auth_codes WHERE code = ? FOR UPDATE"
	case DialectSQLite:
		selectQuery = "SELECT code, client_id, user_id, redirect_uri, scope, code_challenge, code_challenge_method, expires_at, created_at FROM oauth2_auth_codes WHERE code = ?"
	}

	var authCode storage.AuthCode
	err = tx.QueryRowContext(ctx, selectQuery, code).Scan(
		&authCode.Code,
		&authCode.ClientID,
		&authCode.UserID,
		&authCode.RedirectURI,
		&authCode.Scope,
		&authCode.CodeChallenge,
		&authCode.CodeChallengeMethod,
		&authCode.ExpiresAt,
		&authCode.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}

	var deleteQuery string
	switch s.dialect {
	case DialectPostgres:
		deleteQuery = "DELETE FROM oauth2_auth_codes WHERE code = $1"
	default:
		deleteQuery = "DELETE FROM oauth2_auth_codes WHERE code = ?"
	}

	res, err := tx.ExecContext(ctx, deleteQuery, code)
	if err != nil {
		return nil, err
	}
	rowsAffected, err := res.RowsAffected()
	if err != nil {
		return nil, err
	}
	if rowsAffected == 0 {
		return nil, storage.ErrNotFound
	}

	if err := tx.Commit(); err != nil {
		return nil, err
	}

	if authCode.IsExpired() {
		return nil, storage.ErrExpired
	}

	return &authCode, nil
}

// SaveToken stores or updates an OAuth 2.0 access and/or refresh token.
func (s *SQLStore) SaveToken(ctx context.Context, token *storage.Token) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	var refreshToken sql.NullString
	if token.RefreshToken != "" {
		refreshToken = sql.NullString{String: token.RefreshToken, Valid: true}
	}

	var refreshExpiresAt sql.NullTime
	if !token.RefreshExpiresAt.IsZero() {
		refreshExpiresAt = sql.NullTime{Time: token.RefreshExpiresAt, Valid: true}
	}

	var query string
	switch s.dialect {
	case DialectPostgres:
		query = `INSERT INTO oauth2_tokens (access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
			ON CONFLICT (access_token_id) DO UPDATE SET
				refresh_token = EXCLUDED.refresh_token,
				client_id = EXCLUDED.client_id,
				user_id = EXCLUDED.user_id,
				scope = EXCLUDED.scope,
				token_type = EXCLUDED.token_type,
				access_expires_at = EXCLUDED.access_expires_at,
				refresh_expires_at = EXCLUDED.refresh_expires_at,
				is_revoked = EXCLUDED.is_revoked`
	case DialectSQLite:
		query = `INSERT INTO oauth2_tokens (access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (access_token_id) DO UPDATE SET
				refresh_token = excluded.refresh_token,
				client_id = excluded.client_id,
				user_id = excluded.user_id,
				scope = excluded.scope,
				token_type = excluded.token_type,
				access_expires_at = excluded.access_expires_at,
				refresh_expires_at = excluded.refresh_expires_at,
				is_revoked = excluded.is_revoked`
	case DialectMySQL:
		query = `INSERT INTO oauth2_tokens (access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE
				refresh_token = VALUES(refresh_token),
				client_id = VALUES(client_id),
				user_id = VALUES(user_id),
				scope = VALUES(scope),
				token_type = VALUES(token_type),
				access_expires_at = VALUES(access_expires_at),
				refresh_expires_at = VALUES(refresh_expires_at),
				is_revoked = VALUES(is_revoked)`
	}

	_, err := s.db.ExecContext(ctx, query,
		token.AccessTokenID,
		refreshToken,
		token.ClientID,
		token.UserID,
		token.Scope,
		token.TokenType,
		token.AccessExpiresAt,
		refreshExpiresAt,
		token.IsRevoked,
		token.CreatedAt,
	)
	return err
}

// GetTokenByAccess retrieves a token by its access token ID.
func (s *SQLStore) GetTokenByAccess(ctx context.Context, accessTokenID string) (*storage.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	query := "SELECT access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at FROM oauth2_tokens WHERE access_token_id = ?"
	if s.dialect == DialectPostgres {
		query = "SELECT access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at FROM oauth2_tokens WHERE access_token_id = $1"
	}

	return s.scanToken(ctx, query, accessTokenID)
}

// GetTokenByRefresh retrieves a token by its refresh token string.
func (s *SQLStore) GetTokenByRefresh(ctx context.Context, refreshToken string) (*storage.Token, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	query := "SELECT access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at FROM oauth2_tokens WHERE refresh_token = ?"
	if s.dialect == DialectPostgres {
		query = "SELECT access_token_id, refresh_token, client_id, user_id, scope, token_type, access_expires_at, refresh_expires_at, is_revoked, created_at FROM oauth2_tokens WHERE refresh_token = $1"
	}

	return s.scanToken(ctx, query, refreshToken)
}

func (s *SQLStore) scanToken(ctx context.Context, query string, arg any) (*storage.Token, error) {
	var token storage.Token
	var refreshToken sql.NullString
	var refreshExpiresAt sql.NullTime

	err := s.db.QueryRowContext(ctx, query, arg).Scan(
		&token.AccessTokenID,
		&refreshToken,
		&token.ClientID,
		&token.UserID,
		&token.Scope,
		&token.TokenType,
		&token.AccessExpiresAt,
		&refreshExpiresAt,
		&token.IsRevoked,
		&token.CreatedAt,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, storage.ErrNotFound
		}
		return nil, err
	}

	if refreshToken.Valid {
		token.RefreshToken = refreshToken.String
	}
	if refreshExpiresAt.Valid {
		token.RefreshExpiresAt = refreshExpiresAt.Time
	}

	return &token, nil
}

// RevokeAccessToken marks an access token as revoked.
func (s *SQLStore) RevokeAccessToken(ctx context.Context, accessTokenID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	query := "UPDATE oauth2_tokens SET is_revoked = ? WHERE access_token_id = ?"
	if s.dialect == DialectPostgres {
		query = "UPDATE oauth2_tokens SET is_revoked = $1 WHERE access_token_id = $2"
	}

	_, err := s.db.ExecContext(ctx, query, true, accessTokenID)
	return err
}

// RevokeRefreshToken marks a refresh token as revoked.
func (s *SQLStore) RevokeRefreshToken(ctx context.Context, refreshToken string) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	query := "UPDATE oauth2_tokens SET is_revoked = ? WHERE refresh_token = ?"
	if s.dialect == DialectPostgres {
		query = "UPDATE oauth2_tokens SET is_revoked = $1 WHERE refresh_token = $2"
	}

	_, err := s.db.ExecContext(ctx, query, true, refreshToken)
	return err
}

// CleanExpired deletes expired authorization codes and expired tokens from the database.
// It returns the total number of rows deleted.
func (s *SQLStore) CleanExpired(ctx context.Context) (int64, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	now := time.Now().UTC()
	var totalDeleted int64

	// Delete expired auth codes
	authCodeQuery := "DELETE FROM oauth2_auth_codes WHERE expires_at < ?"
	if s.dialect == DialectPostgres {
		authCodeQuery = "DELETE FROM oauth2_auth_codes WHERE expires_at < $1"
	}
	res1, err := s.db.ExecContext(ctx, authCodeQuery, now)
	if err != nil {
		return 0, fmt.Errorf("storage/sql: clean expired auth codes: %w", err)
	}
	if n, err := res1.RowsAffected(); err == nil {
		totalDeleted += n
	}

	// Delete expired tokens: where access_expires_at is past AND (refresh_expires_at IS NULL OR refresh_expires_at < now)
	tokenQuery := "DELETE FROM oauth2_tokens WHERE access_expires_at < ? AND (refresh_expires_at IS NULL OR refresh_expires_at < ?)"
	if s.dialect == DialectPostgres {
		tokenQuery = "DELETE FROM oauth2_tokens WHERE access_expires_at < $1 AND (refresh_expires_at IS NULL OR refresh_expires_at < $2)"
	}
	res2, err := s.db.ExecContext(ctx, tokenQuery, now, now)
	if err != nil {
		return totalDeleted, fmt.Errorf("storage/sql: clean expired tokens: %w", err)
	}
	if n, err := res2.RowsAffected(); err == nil {
		totalDeleted += n
	}

	return totalDeleted, nil
}

