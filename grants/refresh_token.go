package grants

import (
	"context"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/token"
)

// RefreshTokenGrant implements the OAuth 2.0 Refresh Token Grant (RFC 6749 §6).
type RefreshTokenGrant struct {
	store              storage.Store
	tokenGen           token.TokenGenerator
	accessTTL          time.Duration
	refreshTTL         time.Duration
	rotateRefreshToken bool
}

// NewRefreshToken creates a new RefreshTokenGrant handler.
func NewRefreshToken(store storage.Store, tokenGen token.TokenGenerator, accessTTL, refreshTTL time.Duration, rotateRefreshToken bool) *RefreshTokenGrant {
	return &RefreshTokenGrant{
		store:              store,
		tokenGen:           tokenGen,
		accessTTL:          accessTTL,
		refreshTTL:         refreshTTL,
		rotateRefreshToken: rotateRefreshToken,
	}
}

// GrantType returns the grant type string for refresh_token.
func (g *RefreshTokenGrant) GrantType() string {
	return GrantTypeRefreshToken
}

// HandleToken processes a refresh token token request.
func (g *RefreshTokenGrant) HandleToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	if req.RefreshToken == "" {
		return nil, goauth2.ErrInvalidRequest.WithDescription("refresh_token is required")
	}

	// Authenticate client (public clients are allowed)
	client, err := authenticateClient(ctx, g.store, req, GrantTypeRefreshToken, true)
	if err != nil {
		return nil, err
	}

	// Retrieve stored token by refresh token
	storedToken, err := g.store.GetTokenByRefresh(ctx, req.RefreshToken)
	if err != nil || storedToken == nil {
		return nil, goauth2.ErrInvalidGrant.WithDescription("invalid refresh token")
	}

	if storedToken.IsRevoked {
		return nil, goauth2.ErrInvalidGrant.WithDescription("refresh token has been revoked")
	}

	if storedToken.IsRefreshExpired() {
		return nil, goauth2.ErrInvalidGrant.WithDescription("refresh token has expired")
	}

	// Validate client binding
	if storedToken.ClientID != client.ID {
		return nil, goauth2.ErrInvalidGrant.WithDescription("refresh token was issued to a different client")
	}

	// Handle scope (narrowing permitted, expanding rejected)
	grantedScope := storedToken.Scope
	if req.Scope != "" {
		if !isScopeSubset(req.Scope, storedToken.Scope) {
			return nil, goauth2.ErrInvalidScope.WithDescription("requested scope exceeds originally granted scope")
		}
		grantedScope = req.Scope
	}

	// Generate new access token
	tokenData := &token.TokenData{
		ClientID:  client.ID,
		UserID:    storedToken.UserID,
		Scope:     grantedScope,
		ExpiresIn: g.accessTTL,
	}

	accessToken, tokenID, err := g.tokenGen.GenerateAccessToken(ctx, tokenData)
	if err != nil {
		return nil, goauth2.ErrServerError.WithDescription("failed to generate access token")
	}

	now := time.Now().UTC()
	var finalRefreshToken string

	if g.rotateRefreshToken {
		// Generate new refresh token
		refreshTokenData := &token.TokenData{
			ClientID:  client.ID,
			UserID:    storedToken.UserID,
			Scope:     grantedScope,
			ExpiresIn: g.refreshTTL,
		}
		newRefreshToken, err := g.tokenGen.GenerateRefreshToken(ctx, refreshTokenData)
		if err != nil {
			return nil, goauth2.ErrServerError.WithDescription("failed to generate refresh token")
		}

		// Revoke old refresh token
		if err := g.store.RevokeRefreshToken(ctx, req.RefreshToken); err != nil {
			return nil, goauth2.ErrServerError.WithDescription("failed to revoke old refresh token")
		}

		finalRefreshToken = newRefreshToken

		tokenRecord := &storage.Token{
			AccessTokenID: tokenID,
			RefreshToken:  newRefreshToken,
			ClientID:      client.ID,
			UserID:        storedToken.UserID,
			Scope:         grantedScope,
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
	} else {
		finalRefreshToken = req.RefreshToken

		tokenRecord := &storage.Token{
			AccessTokenID:    tokenID,
			RefreshToken:     req.RefreshToken,
			ClientID:         client.ID,
			UserID:           storedToken.UserID,
			Scope:            grantedScope,
			TokenType:        "Bearer",
			AccessExpiresAt:  now.Add(g.accessTTL),
			RefreshExpiresAt: storedToken.RefreshExpiresAt,
			IsRevoked:        false,
			CreatedAt:        now,
		}

		if err := g.store.SaveToken(ctx, tokenRecord); err != nil {
			return nil, goauth2.ErrServerError.WithDescription("failed to save token")
		}
	}

	return &TokenResponse{
		AccessToken:  accessToken,
		TokenType:    "Bearer",
		RefreshToken: finalRefreshToken,
		Scope:        grantedScope,
		ExpiresIn:    int64(g.accessTTL.Seconds()),
	}, nil
}
