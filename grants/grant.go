package grants

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"

	"github.com/itsmeabde/goauth2/storage"
)

// Standard OAuth 2.0 grant types.
const (
	GrantTypeAuthorizationCode = "authorization_code"
	GrantTypeClientCredentials = "client_credentials"
	GrantTypeRefreshToken      = "refresh_token"
)

// OAuthError represents an RFC 6749 compliant error response.
type OAuthError struct {
	Err         string `json:"error"`
	Description string `json:"error_description,omitempty"`
	URI         string `json:"error_uri,omitempty"`
	StatusCode  int    `json:"-"`
}

// Error implements the error interface.
func (e *OAuthError) Error() string {
	if e.Description != "" {
		return fmt.Sprintf("%s: %s", e.Err, e.Description)
	}
	return e.Err
}

// WithDescription returns a copy of OAuthError with the specified description.
func (e *OAuthError) WithDescription(desc string) *OAuthError {
	return &OAuthError{
		Err:         e.Err,
		Description: desc,
		URI:         e.URI,
		StatusCode:  e.StatusCode,
	}
}

// WithURI returns a copy of OAuthError with the specified error URI.
func (e *OAuthError) WithURI(uri string) *OAuthError {
	return &OAuthError{
		Err:         e.Err,
		Description: e.Description,
		URI:         uri,
		StatusCode:  e.StatusCode,
	}
}

// WriteJSON writes the OAuthError as an RFC 6749 JSON response.
func (e *OAuthError) WriteJSON(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(e.StatusCode)
	_ = json.NewEncoder(w).Encode(e)
}

// As implements custom errors.As matching for cross-package OAuthError structures.
func (e *OAuthError) As(target any) bool {
	val := reflect.ValueOf(target)
	if val.Kind() != reflect.Ptr || val.IsNil() {
		return false
	}
	elem := val.Elem()
	if elem.Kind() != reflect.Ptr {
		return false
	}
	tElem := elem.Type().Elem()
	if tElem.Kind() == reflect.Struct {
		if _, hasErr := tElem.FieldByName("Err"); hasErr {
			if _, hasDesc := tElem.FieldByName("Description"); hasDesc {
				newVal := reflect.New(tElem)
				if f := newVal.Elem().FieldByName("Err"); f.IsValid() && f.CanSet() {
					f.SetString(e.Err)
				}
				if f := newVal.Elem().FieldByName("Description"); f.IsValid() && f.CanSet() {
					f.SetString(e.Description)
				}
				if f := newVal.Elem().FieldByName("URI"); f.IsValid() && f.CanSet() {
					f.SetString(e.URI)
				}
				if f := newVal.Elem().FieldByName("StatusCode"); f.IsValid() && f.CanSet() {
					f.SetInt(int64(e.StatusCode))
				}
				elem.Set(newVal)
				return true
			}
		}
	}
	return false
}

// Predefined OAuth2 standard errors for grants.
var (
	ErrInvalidRequest       = &OAuthError{Err: "invalid_request", StatusCode: http.StatusBadRequest}
	ErrInvalidClient        = &OAuthError{Err: "invalid_client", StatusCode: http.StatusUnauthorized}
	ErrInvalidGrant         = &OAuthError{Err: "invalid_grant", StatusCode: http.StatusBadRequest}
	ErrUnauthorizedClient   = &OAuthError{Err: "unauthorized_client", StatusCode: http.StatusBadRequest}
	ErrUnsupportedGrantType = &OAuthError{Err: "unsupported_grant_type", StatusCode: http.StatusBadRequest}
	ErrInvalidScope         = &OAuthError{Err: "invalid_scope", StatusCode: http.StatusBadRequest}
	ErrServerError          = &OAuthError{Err: "server_error", StatusCode: http.StatusInternalServerError}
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
		return nil, ErrInvalidClient.WithDescription("client_id is required")
	}

	client, err := store.GetClient(ctx, req.ClientID)
	if err != nil || client == nil {
		return nil, ErrInvalidClient.WithDescription("invalid client")
	}

	if client.IsPublic && !allowPublic {
		return nil, ErrUnauthorizedClient.WithDescription("public clients cannot use this grant type")
	}

	if !client.IsPublic {
		if !client.ValidateSecret(req.ClientSecret) {
			return nil, ErrInvalidClient.WithDescription("invalid client credentials")
		}
	}

	if len(client.GrantTypes) > 0 && !client.HasGrantType(grantType) {
		return nil, ErrUnauthorizedClient.WithDescription("client not authorized for this grant type")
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
