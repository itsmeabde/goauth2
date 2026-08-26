package token

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

var (
	ErrInvalidToken             = errors.New("token: invalid token")
	ErrExpiredToken             = errors.New("token: token is expired")
	ErrInvalidSignature         = errors.New("token: invalid token signature")
	ErrInvalidIssuer            = errors.New("token: invalid token issuer")
	ErrInvalidAudience          = errors.New("token: invalid token audience")
	ErrUnsupportedSigningMethod = errors.New("token: unsupported signing method")
	ErrMissingKey               = errors.New("token: missing signing or verification key")
)

// TokenData holds the input parameters for generating tokens.
type TokenData struct {
	ClientID     string
	UserID       string
	Scope        string
	ExpiresIn    time.Duration
	CustomClaims map[string]any
}

// TokenClaims represents the claims encoded in a JWT access token.
type TokenClaims struct {
	jwt.RegisteredClaims
	ClientID     string         `json:"client_id,omitempty"`
	UserID       string         `json:"user_id,omitempty"`
	Scope        string         `json:"scope,omitempty"`
	CustomClaims map[string]any `json:"custom_claims,omitempty"`
}

// UnmarshalJSON unmarshals JSON data into TokenClaims and preserves custom claims.
func (c *TokenClaims) UnmarshalJSON(data []byte) error {
	type Alias TokenClaims
	var alias Alias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	*c = TokenClaims(alias)

	// In addition to standard fields, capture any top-level custom claims
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}

	standardFields := map[string]bool{
		"iss": true, "sub": true, "aud": true, "exp": true,
		"nbf": true, "iat": true, "jti": true,
		"client_id": true, "user_id": true, "scope": true,
		"custom_claims": true,
	}

	for k, v := range raw {
		if !standardFields[k] {
			if c.CustomClaims == nil {
				c.CustomClaims = make(map[string]any)
			}
			c.CustomClaims[k] = v
		}
	}

	if c.UserID == "" && c.Subject != "" && c.Subject != c.ClientID {
		c.UserID = c.Subject
	}

	return nil
}

// TokenGenerator generates access tokens and refresh tokens.
type TokenGenerator interface {
	GenerateAccessToken(ctx context.Context, data *TokenData) (token string, tokenID string, err error)
	GenerateRefreshToken(ctx context.Context, data *TokenData) (token string, err error)
}

// TokenValidator validates access tokens.
type TokenValidator interface {
	ValidateAccessToken(ctx context.Context, tokenString string) (*TokenClaims, error)
}
