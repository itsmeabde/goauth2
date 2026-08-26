package grants

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/token"
)

// AuthorizationCodeGrant implements the OAuth 2.0 Authorization Code Grant (RFC 6749 §4.1) with PKCE (RFC 7636).
type AuthorizationCodeGrant struct {
	store      storage.Store
	tokenGen   token.TokenGenerator
	accessTTL  time.Duration
	refreshTTL time.Duration
}

// NewAuthorizationCode creates a new AuthorizationCodeGrant handler.
func NewAuthorizationCode(store storage.Store, tokenGen token.TokenGenerator, accessTTL, refreshTTL time.Duration) *AuthorizationCodeGrant {
	return &AuthorizationCodeGrant{
		store:      store,
		tokenGen:   tokenGen,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
	}
}

// GrantType returns the grant type string for authorization_code.
func (g *AuthorizationCodeGrant) GrantType() string {
	return GrantTypeAuthorizationCode
}

// HandleToken processes an authorization code token request.
func (g *AuthorizationCodeGrant) HandleToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	if req.Code == "" {
		return nil, goauth2.ErrInvalidRequest.WithDescription("code is required")
	}

	// Authenticate client (public clients are allowed)
	client, err := authenticateClient(ctx, g.store, req, GrantTypeAuthorizationCode, true)
	if err != nil {
		return nil, err
	}

	// Atomically retrieve and consume authorization code
	authCode, err := g.store.GetAndConsumeAuthCode(ctx, req.Code)
	if err != nil {
		return nil, goauth2.ErrInvalidGrant.WithDescription("invalid or expired authorization code")
	}

	if authCode.IsExpired() {
		return nil, goauth2.ErrInvalidGrant.WithDescription("authorization code has expired")
	}

	// Validate client binding
	if authCode.ClientID != client.ID {
		return nil, goauth2.ErrInvalidGrant.WithDescription("authorization code was issued to a different client")
	}

	// Validate redirect URI
	if authCode.RedirectURI != "" || req.RedirectURI != "" {
		if authCode.RedirectURI != req.RedirectURI {
			return nil, goauth2.ErrInvalidGrant.WithDescription("redirect_uri mismatch")
		}
	}

	// Verify PKCE if code challenge is present or client is public
	if authCode.CodeChallenge != "" {
		if req.CodeVerifier == "" {
			return nil, goauth2.ErrInvalidGrant.WithDescription("code_verifier is required for PKCE")
		}

		if err := verifyPKCE(req.CodeVerifier, authCode.CodeChallenge, authCode.CodeChallengeMethod); err != nil {
			return nil, err
		}
	} else if client.IsPublic {
		return nil, goauth2.ErrInvalidGrant.WithDescription("PKCE is required for public clients")
	}

	// Generate access token
	tokenData := &token.TokenData{
		ClientID:  client.ID,
		UserID:    authCode.UserID,
		Scope:     authCode.Scope,
		ExpiresIn: g.accessTTL,
	}

	accessToken, tokenID, err := g.tokenGen.GenerateAccessToken(ctx, tokenData)
	if err != nil {
		return nil, goauth2.ErrServerError.WithDescription("failed to generate access token")
	}

	// Generate refresh token if refreshTTL > 0
	var refreshToken string
	if g.refreshTTL > 0 {
		refreshTokenData := &token.TokenData{
			ClientID:  client.ID,
			UserID:    authCode.UserID,
			Scope:     authCode.Scope,
			ExpiresIn: g.refreshTTL,
		}
		refreshToken, err = g.tokenGen.GenerateRefreshToken(ctx, refreshTokenData)
		if err != nil {
			return nil, goauth2.ErrServerError.WithDescription("failed to generate refresh token")
		}
	}

	// Save token in store
	now := time.Now().UTC()
	tokenRecord := &storage.Token{
		AccessTokenID: tokenID,
		RefreshToken:  refreshToken,
		ClientID:      client.ID,
		UserID:        authCode.UserID,
		Scope:         authCode.Scope,
		TokenType:     "Bearer",
		AccessExpiresAt: now.Add(g.accessTTL),
		RefreshExpiresAt: func() time.Time {
			if g.refreshTTL > 0 {
				return now.Add(g.refreshTTL)
			}
			return time.Time{}
		}(),
		IsRevoked: false,
		CreatedAt: now,
	}

	if err := g.store.SaveToken(ctx, tokenRecord); err != nil {
		return nil, goauth2.ErrServerError.WithDescription("failed to save token")
	}

	return &TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		RefreshToken: refreshToken,
		Scope:        authCode.Scope,
		ExpiresIn:    int64(g.accessTTL.Seconds()),
	}, nil
}

// verifyPKCE checks the code_verifier against the code_challenge using the specified method.
func verifyPKCE(verifier, challenge, method string) error {
	switch method {
	case "S256", "":
		h := sha256.Sum256([]byte(verifier))
		computed := base64.RawURLEncoding.EncodeToString(h[:])
		if subtle.ConstantTimeCompare([]byte(computed), []byte(challenge)) != 1 {
			return goauth2.ErrInvalidGrant.WithDescription("invalid code_verifier")
		}
		return nil
	case "plain":
		if subtle.ConstantTimeCompare([]byte(verifier), []byte(challenge)) != 1 {
			return goauth2.ErrInvalidGrant.WithDescription("invalid code_verifier")
		}
		return nil
	default:
		return goauth2.ErrInvalidGrant.WithDescription("unsupported code_challenge_method")
	}
}
