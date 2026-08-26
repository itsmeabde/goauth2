package grants

import (
	"context"
	"strings"
	"time"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/token"
)

// ClientCredentialsGrant implements the OAuth 2.0 Client Credentials Grant (RFC 6749 §4.4).
type ClientCredentialsGrant struct {
	store     storage.Store
	tokenGen  token.TokenGenerator
	accessTTL time.Duration
}

// NewClientCredentials creates a new ClientCredentialsGrant handler.
func NewClientCredentials(store storage.Store, tokenGen token.TokenGenerator, accessTTL time.Duration) *ClientCredentialsGrant {
	return &ClientCredentialsGrant{
		store:     store,
		tokenGen:  tokenGen,
		accessTTL: accessTTL,
	}
}

// GrantType returns the grant type string for client_credentials.
func (g *ClientCredentialsGrant) GrantType() string {
	return GrantTypeClientCredentials
}

// HandleToken processes a client credentials token request.
func (g *ClientCredentialsGrant) HandleToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error) {
	// Authenticate confidential client (public clients are disallowed for client_credentials)
	client, err := authenticateClient(ctx, g.store, req, GrantTypeClientCredentials, false)
	if err != nil {
		return nil, err
	}

	// Validate and resolve scope
	grantedScope := req.Scope
	if grantedScope != "" {
		if !client.HasScope(grantedScope) {
			return nil, goauth2.ErrInvalidScope.WithDescription("requested scope exceeds client allowed scopes")
		}
	} else if len(client.Scopes) > 0 {
		grantedScope = strings.Join(client.Scopes, " ")
	}

	// Generate access token
	tokenData := &token.TokenData{
		ClientID:  client.ID,
		UserID:    "",
		Scope:     grantedScope,
		ExpiresIn: g.accessTTL,
	}

	accessToken, tokenID, err := g.tokenGen.GenerateAccessToken(ctx, tokenData)
	if err != nil {
		return nil, goauth2.ErrServerError.WithDescription("failed to generate access token")
	}

	// Save token in store
	now := time.Now().UTC()
	tokenRecord := &storage.Token{
		AccessTokenID:   tokenID,
		ClientID:        client.ID,
		UserID:          "",
		Scope:           grantedScope,
		TokenType:       "Bearer",
		AccessExpiresAt: now.Add(g.accessTTL),
		IsRevoked:       false,
		CreatedAt:       now,
	}

	if err := g.store.SaveToken(ctx, tokenRecord); err != nil {
		return nil, goauth2.ErrServerError.WithDescription("failed to save token")
	}

	return &TokenResponse{
		AccessToken: accessToken,
		TokenType:   "Bearer",
		Scope:       grantedScope,
		ExpiresIn:   int64(g.accessTTL.Seconds()),
	}, nil
}
