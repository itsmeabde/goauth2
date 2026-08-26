package grants

import (
	"context"
	"net/url"
	"strings"

	"github.com/itsmeabde/goauth2"
	"github.com/itsmeabde/goauth2/storage"
)

// Standard OAuth 2.0 grant types.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeRefreshToken      = "refresh_token"
)

// TokenRequest contains the standard and custom parameters passed in a token endpoint request.
type TokenRequest struct {
	GrantType    string
	ClientID     string
	ClientSecret string
	Code         string
	RedirectURI  string
	CodeVerifier string
	RefreshToken string
	Scope        string
	RawForm      url.Values
	Context      context.Context
}

// TokenResponse represents a successful token endpoint response according to RFC 6749.
type TokenResponse struct {
	AccessToken  string `json:"access_token"`
	TokenType    string `json:"token_type"`
	RefreshToken string `json:"refresh_token,omitempty"`
	Scope        string `json:"scope,omitempty"`
	ExpiresIn    int64  `json:"expires_in"`
}

// GrantHandler processes a specific OAuth 2.0 grant type.
type GrantHandler interface {
	GrantType() string
	HandleToken(ctx context.Context, req *TokenRequest) (*TokenResponse, error)
}

// authenticateClient validates client ID, existence, secret (if confidential), and grant type permission.
func authenticateClient(ctx context.Context, store storage.ClientStore, req *TokenRequest, grantType string, allowPublic bool) (*storage.Client, error) {
	if req.ClientID == "" {
		return nil, goauth2.ErrInvalidClient.WithDescription("client_id is required")
	}

	client, err := store.GetClient(ctx, req.ClientID)
	if err != nil || client == nil {
		return nil, goauth2.ErrInvalidClient.WithDescription("invalid client")
	}

	if client.IsPublic && !allowPublic {
		return nil, goauth2.ErrUnauthorizedClient.WithDescription("public clients cannot use this grant type")
	}

	if !client.IsPublic {
		if !client.ValidateSecret(req.ClientSecret) {
			return nil, goauth2.ErrInvalidClient.WithDescription("invalid client credentials")
		}
	}

	if len(client.GrantTypes) > 0 && !client.HasGrantType(grantType) {
		return nil, goauth2.ErrUnauthorizedClient.WithDescription("client not authorized for this grant type")
	}

	return client, nil
}

// isScopeSubset checks if all tokens in requested are present in allowed.
func isScopeSubset(requested, allowed string) bool {
	if strings.TrimSpace(requested) == "" {
		return true
	}
	allowedTokens := make(map[string]struct{})
	for _, s := range strings.Fields(allowed) {
		allowedTokens[s] = struct{}{}
	}
	for _, req := range strings.Fields(requested) {
		if _, ok := allowedTokens[req]; !ok {
			return false
		}
	}
	return true
}
