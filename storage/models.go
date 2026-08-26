package storage

import (
	"crypto/subtle"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Client represents an OAuth 2.0 client application.
type Client struct {
	ID            string    `json:"id"`
	Secret        string    `json:"secret,omitempty"`
	Name          string    `json:"name"`
	RedirectURIs  []string  `json:"redirect_uris"`
	GrantTypes    []string  `json:"grant_types"`
	ResponseTypes []string  `json:"response_types"`
	Scopes        []string  `json:"scopes"`
	IsPublic      bool      `json:"is_public"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ValidateSecret validates a provided raw secret against the stored client secret.
// It supports bcrypt hashed secrets as well as constant-time comparison for plaintext secrets.
func (c *Client) ValidateSecret(rawSecret string) bool {
	if c.Secret == "" {
		return rawSecret == ""
	}

	// Try bcrypt comparison first
	if err := bcrypt.CompareHashAndPassword([]byte(c.Secret), []byte(rawSecret)); err == nil {
		return true
	}

	// Fallback to constant-time string comparison
	return subtle.ConstantTimeCompare([]byte(c.Secret), []byte(rawSecret)) == 1
}

// HasRedirectURI checks if the specified redirect URI is registered for this client.
func (c *Client) HasRedirectURI(uri string) bool {
	for _, u := range c.RedirectURIs {
		if u == uri {
			return true
		}
	}
	return false
}

// HasGrantType checks if the specified grant type is permitted for this client.
func (c *Client) HasGrantType(grantType string) bool {
	for _, gt := range c.GrantTypes {
		if gt == grantType {
			return true
		}
	}
	return false
}

// HasResponseType checks if the specified response type is permitted for this client.
func (c *Client) HasResponseType(responseType string) bool {
	for _, rt := range c.ResponseTypes {
		if rt == responseType {
			return true
		}
	}
	return false
}

// HasScope checks if the client is permitted to request all the scopes in the given space-separated scope string.
func (c *Client) HasScope(scope string) bool {
	if strings.TrimSpace(scope) == "" {
		return true
	}

	requested := strings.Fields(scope)
	allowed := make(map[string]struct{}, len(c.Scopes))
	for _, s := range c.Scopes {
		allowed[s] = struct{}{}
	}

	for _, req := range requested {
		if _, ok := allowed[req]; !ok {
			return false
		}
	}
	return true
}

// AuthCode represents a single-use authorization code.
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

// IsExpired checks if the authorization code has expired.
func (a *AuthCode) IsExpired() bool {
	return time.Now().After(a.ExpiresAt)
}

// Token represents an issued OAuth 2.0 access and/or refresh token.
type Token struct {
	AccessTokenID    string    `json:"access_token_id"`
	RefreshToken     string    `json:"refresh_token,omitempty"`
	ClientID         string    `json:"client_id"`
	UserID           string    `json:"user_id,omitempty"`
	Scope            string    `json:"scope"`
	TokenType        string    `json:"token_type"`
	AccessExpiresAt  time.Time `json:"access_expires_at"`
	RefreshExpiresAt time.Time `json:"refresh_expires_at,omitempty"`
	IsRevoked        bool      `json:"is_revoked"`
	CreatedAt        time.Time `json:"created_at"`
}

// IsAccessExpired checks if the access token has expired.
func (t *Token) IsAccessExpired() bool {
	return time.Now().After(t.AccessExpiresAt)
}

// IsRefreshExpired checks if the refresh token has expired.
func (t *Token) IsRefreshExpired() bool {
	if t.RefreshExpiresAt.IsZero() {
		return false
	}
	return time.Now().After(t.RefreshExpiresAt)
}

// IsActive checks if the token is active (not revoked and not access expired).
func (t *Token) IsActive() bool {
	return !t.IsRevoked && !t.IsAccessExpired()
}
