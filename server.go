package goauth2

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/itsmeabde/goauth2/grants"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/token"
)

// AuthorizeRequest contains parsed and validated parameters from an authorization request.
type AuthorizeRequest struct {
	ClientID            string
	RedirectURI         string
	ResponseType        string
	Scope               string
	State               string
	CodeChallenge       string
	CodeChallengeMethod string
	RawQuery            url.Values
}

// Server is the central OAuth 2.0 Authorization Server.
type Server struct {
	config Config
	store  storage.Store
	grants map[string]grants.GrantHandler
	token  token.TokenGenerator
	mu     sync.RWMutex
}

// NewServer initializes a new OAuth 2.0 Authorization Server with the provided configuration.
func NewServer(cfg Config) *Server {
	if cfg.AccessTokenTTL <= 0 {
		cfg.AccessTokenTTL = time.Hour
	}
	if cfg.RefreshTokenTTL <= 0 {
		cfg.RefreshTokenTTL = 24 * time.Hour
	}
	if cfg.AuthCodeTTL <= 0 {
		cfg.AuthCodeTTL = 10 * time.Minute
	}

	if cfg.TokenValidator == nil && cfg.TokenGenerator != nil {
		if tv, ok := cfg.TokenGenerator.(token.TokenValidator); ok {
			cfg.TokenValidator = tv
		}
	}

	srv := &Server{
		config: cfg,
		store:  cfg.Store,
		grants: make(map[string]grants.GrantHandler),
		token:  cfg.TokenGenerator,
	}

	if cfg.Store != nil && cfg.TokenGenerator != nil {
		srv.RegisterGrant(grants.NewAuthorizationCode(cfg.Store, cfg.TokenGenerator, cfg.AccessTokenTTL, cfg.RefreshTokenTTL))
		srv.RegisterGrant(grants.NewClientCredentials(cfg.Store, cfg.TokenGenerator, cfg.AccessTokenTTL))
		srv.RegisterGrant(grants.NewRefreshToken(cfg.Store, cfg.TokenGenerator, cfg.AccessTokenTTL, cfg.RefreshTokenTTL, cfg.RotateRefreshToken))
	}

	return srv
}

// RegisterGrant registers a grant handler on the authorization server.
func (s *Server) RegisterGrant(g grants.GrantHandler) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[g.GrantType()] = g
}

// ValidateAuthorizeRequest parses and validates an incoming OAuth2 authorization request.
func (s *Server) ValidateAuthorizeRequest(r *http.Request) (*AuthorizeRequest, error) {
	if err := r.ParseForm(); err != nil {
		return nil, ErrInvalidRequest.WithDescription("failed to parse request parameters")
	}

	q := r.Form
	if len(q) == 0 {
		q = r.URL.Query()
	}

	clientID := q.Get("client_id")
	if clientID == "" {
		return nil, ErrInvalidRequest.WithDescription("client_id is required")
	}

	if s.store == nil {
		return nil, ErrServerError.WithDescription("storage not configured")
	}

	client, err := s.store.GetClient(r.Context(), clientID)
	if err != nil || client == nil {
		return nil, ErrInvalidClient.WithDescription("client not found")
	}

	// Validate response_type
	responseType := q.Get("response_type")
	if responseType == "" {
		return nil, ErrInvalidRequest.WithDescription("response_type is required")
	}
	if responseType != "code" {
		return nil, ErrInvalidRequest.WithDescription("response_type must be code")
	}
	if len(client.ResponseTypes) > 0 && !client.HasResponseType(responseType) {
		return nil, ErrInvalidRequest.WithDescription("client not authorized for this response_type")
	}

	// Validate redirect_uri
	redirectURI := q.Get("redirect_uri")
	if redirectURI != "" {
		if !client.HasRedirectURI(redirectURI) {
			return nil, ErrInvalidRequest.WithDescription("redirect_uri is not registered")
		}
	} else {
		if len(client.RedirectURIs) == 1 {
			redirectURI = client.RedirectURIs[0]
		} else {
			return nil, ErrInvalidRequest.WithDescription("redirect_uri is required")
		}
	}

	// Validate scope
	scope := q.Get("scope")
	if scope != "" {
		if !client.HasScope(scope) {
			return nil, ErrInvalidScope.WithDescription("requested scope exceeds client allowed scopes")
		}
	} else if len(client.Scopes) > 0 {
		scope = strings.Join(client.Scopes, " ")
	}

	state := q.Get("state")

	// PKCE validation
	codeChallenge := q.Get("code_challenge")
	codeChallengeMethod := q.Get("code_challenge_method")

	if client.IsPublic && codeChallenge == "" {
		return nil, ErrInvalidRequest.WithDescription("code_challenge is required for public clients")
	}

	if codeChallenge != "" {
		if codeChallengeMethod == "" {
			codeChallengeMethod = "plain"
		}
		if codeChallengeMethod != "S256" && codeChallengeMethod != "plain" {
			return nil, ErrInvalidRequest.WithDescription("unsupported code_challenge_method")
		}
	}

	return &AuthorizeRequest{
		ClientID:            client.ID,
		RedirectURI:         redirectURI,
		ResponseType:        responseType,
		Scope:               scope,
		State:               state,
		CodeChallenge:       codeChallenge,
		CodeChallengeMethod: codeChallengeMethod,
		RawQuery:            q,
	}, nil
}

// FinishAuthorize generates a single-use authorization code and redirects the user back to the client's redirect URI.
func (s *Server) FinishAuthorize(w http.ResponseWriter, r *http.Request, req *AuthorizeRequest, userID string, approvedScopes string) error {
	if req == nil || req.RedirectURI == "" {
		return ErrInvalidRequest.WithDescription("invalid authorization request")
	}

	finalScope := req.Scope
	if approvedScopes != "" {
		finalScope = approvedScopes
	}

	// Generate 32 bytes of secure random data for authorization code
	codeBytes := make([]byte, 32)
	if _, err := rand.Read(codeBytes); err != nil {
		return ErrServerError.WithDescription("failed to generate authorization code")
	}
	codeStr := base64.RawURLEncoding.EncodeToString(codeBytes)

	expiresAt := time.Now().UTC().Add(s.config.AuthCodeTTL)

	authCode := &storage.AuthCode{
		Code:                codeStr,
		ClientID:            req.ClientID,
		UserID:              userID,
		RedirectURI:         req.RedirectURI,
		Scope:               finalScope,
		CodeChallenge:       req.CodeChallenge,
		CodeChallengeMethod: req.CodeChallengeMethod,
		ExpiresAt:           expiresAt,
		CreatedAt:           time.Now().UTC(),
	}

	if err := s.store.SaveAuthCode(r.Context(), authCode); err != nil {
		return ErrServerError.WithDescription("failed to save authorization code")
	}

	// Build redirect URI with query parameters
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		return ErrInvalidRequest.WithDescription("malformed redirect_uri")
	}

	vals := u.Query()
	vals.Set("code", codeStr)
	if req.State != "" {
		vals.Set("state", req.State)
	}
	u.RawQuery = vals.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
	return nil
}

// HandleAuthorize handles the authorization endpoint (/oauth/authorize).
func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	authReq, err := s.ValidateAuthorizeRequest(r)
	if err != nil {
		WriteError(w, err)
		return
	}

	var userID string
	if s.config.UserAuthenticator != nil {
		uid, err := s.config.UserAuthenticator(r)
		if err != nil {
			WriteError(w, err)
			return
		}
		userID = uid
	} else {
		if uid, ok := GetUserIDFromContext(r.Context()); ok {
			userID = uid
		} else if uid := r.FormValue("user_id"); uid != "" {
			userID = uid
		}
	}

	if userID == "" {
		WriteError(w, ErrInvalidRequest.WithDescription("user authentication required"))
		return
	}

	if err := s.FinishAuthorize(w, r, authReq, userID, authReq.Scope); err != nil {
		WriteError(w, err)
		return
	}
}

// HandleToken handles the token issuance endpoint (/oauth/token).
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, ErrInvalidRequest.WithDescription("method must be POST"))
		return
	}

	if err := r.ParseForm(); err != nil {
		WriteError(w, ErrInvalidRequest.WithDescription("failed to parse request form"))
		return
	}

	clientID, clientSecret, hasBasic := r.BasicAuth()
	if !hasBasic || clientID == "" {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}

	grantType := r.FormValue("grant_type")
	if grantType == "" {
		WriteError(w, ErrInvalidRequest.WithDescription("grant_type is required"))
		return
	}

	s.mu.RLock()
	handler, ok := s.grants[grantType]
	s.mu.RUnlock()

	if !ok || handler == nil {
		WriteError(w, ErrUnsupportedGrantType.WithDescription("unsupported grant_type: "+grantType))
		return
	}

	tokenReq := &grants.TokenRequest{
		GrantType:    grantType,
		ClientID:     clientID,
		ClientSecret: clientSecret,
		Code:         r.FormValue("code"),
		RedirectURI:  r.FormValue("redirect_uri"),
		CodeVerifier: r.FormValue("code_verifier"),
		RefreshToken: r.FormValue("refresh_token"),
		Scope:        r.FormValue("scope"),
		RawForm:      r.Form,
		Context:      r.Context(),
	}

	resp, err := handler.HandleToken(r.Context(), tokenReq)
	if err != nil {
		WriteError(w, err)
		return
	}

	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// IntrospectionResponse represents the response body for RFC 7662 token introspection.
type IntrospectionResponse struct {
	Active    bool           `json:"active"`
	Scope     string         `json:"scope,omitempty"`
	ClientID  string         `json:"client_id,omitempty"`
	TokenType string         `json:"token_type,omitempty"`
	Exp       int64          `json:"exp,omitempty"`
	Iat       int64          `json:"iat,omitempty"`
	Nbf       int64          `json:"nbf,omitempty"`
	Sub       string         `json:"sub,omitempty"`
	Aud       string         `json:"aud,omitempty"`
	Iss       string         `json:"iss,omitempty"`
	Jti       string         `json:"jti,omitempty"`
	Extra     map[string]any `json:"extra,omitempty"`
}

// HandleIntrospect handles the token introspection endpoint (/oauth/introspect) according to RFC 7662.
func (s *Server) HandleIntrospect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, ErrInvalidRequest.WithDescription("method must be POST"))
		return
	}

	if err := r.ParseForm(); err != nil {
		WriteError(w, ErrInvalidRequest.WithDescription("failed to parse form"))
		return
	}

	clientID, clientSecret, hasBasic := r.BasicAuth()
	if !hasBasic || clientID == "" {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}

	if clientID != "" && s.store != nil {
		client, err := s.store.GetClient(r.Context(), clientID)
		if err != nil || client == nil || (!client.IsPublic && !client.ValidateSecret(clientSecret)) {
			WriteError(w, ErrInvalidClient.WithDescription("client authentication failed"))
			return
		}
	}

	tokenStr := r.FormValue("token")
	if tokenStr == "" {
		WriteError(w, ErrInvalidRequest.WithDescription("token is required"))
		return
	}

	writeInactive := func() {
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(IntrospectionResponse{Active: false})
	}

	tokenTypeHint := r.FormValue("token_type_hint")

	// 1. Try TokenValidator (JWT)
	if s.config.TokenValidator != nil && tokenTypeHint != "refresh_token" {
		claims, err := s.config.TokenValidator.ValidateAccessToken(r.Context(), tokenStr)
		if err == nil && claims != nil {
			if s.store != nil && claims.ID != "" {
				if tok, err := s.store.GetTokenByAccess(r.Context(), claims.ID); err == nil && tok != nil {
					if tok.IsRevoked {
						writeInactive()
						return
					}
				}
			}

			resp := IntrospectionResponse{
				Active:    true,
				ClientID:  claims.ClientID,
				Sub:       func() string { if claims.UserID != "" { return claims.UserID }; return claims.Subject }(),
				Scope:     claims.Scope,
				TokenType: "Bearer",
				Jti:       claims.ID,
				Extra:     claims.CustomClaims,
			}
			if claims.ExpiresAt != nil {
				resp.Exp = claims.ExpiresAt.Unix()
			}
			if claims.IssuedAt != nil {
				resp.Iat = claims.IssuedAt.Unix()
			}
			if claims.NotBefore != nil {
				resp.Nbf = claims.NotBefore.Unix()
			}
			if claims.Issuer != "" {
				resp.Iss = claims.Issuer
			}
			if len(claims.Audience) > 0 {
				resp.Aud = claims.Audience[0]
			}

			w.Header().Set("Content-Type", "application/json;charset=UTF-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Pragma", "no-cache")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(resp)
			return
		}
	}

	// 2. Check storage for token
	if s.store == nil {
		writeInactive()
		return
	}

	var storedToken *storage.Token
	var isRefresh bool

	if tokenTypeHint == "refresh_token" {
		if tok, err := s.store.GetTokenByRefresh(r.Context(), tokenStr); err == nil && tok != nil {
			storedToken = tok
			isRefresh = true
		} else if tok, err := s.store.GetTokenByAccess(r.Context(), tokenStr); err == nil && tok != nil {
			storedToken = tok
		}
	} else {
		if tok, err := s.store.GetTokenByAccess(r.Context(), tokenStr); err == nil && tok != nil {
			storedToken = tok
		} else if tok, err := s.store.GetTokenByRefresh(r.Context(), tokenStr); err == nil && tok != nil {
			storedToken = tok
			isRefresh = true
		}
	}

	if storedToken == nil || storedToken.IsRevoked {
		writeInactive()
		return
	}

	if isRefresh {
		if storedToken.IsRefreshExpired() {
			writeInactive()
			return
		}
		resp := IntrospectionResponse{
			Active:    true,
			ClientID:  storedToken.ClientID,
			Sub:       storedToken.UserID,
			Scope:     storedToken.Scope,
			TokenType: "refresh_token",
			Exp:       storedToken.RefreshExpiresAt.Unix(),
			Iat:       storedToken.CreatedAt.Unix(),
		}
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp)
		return
	}

	if storedToken.IsAccessExpired() {
		writeInactive()
		return
	}

	resp := IntrospectionResponse{
		Active:    true,
		ClientID:  storedToken.ClientID,
		Sub:       storedToken.UserID,
		Scope:     storedToken.Scope,
		TokenType: storedToken.TokenType,
		Exp:       storedToken.AccessExpiresAt.Unix(),
		Iat:       storedToken.CreatedAt.Unix(),
	}
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(resp)
}

// HandleRevoke handles the token revocation endpoint (/oauth/revoke) according to RFC 7009.
func (s *Server) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		WriteError(w, ErrInvalidRequest.WithDescription("method must be POST"))
		return
	}

	if err := r.ParseForm(); err != nil {
		WriteError(w, ErrInvalidRequest.WithDescription("failed to parse form"))
		return
	}

	clientID, clientSecret, hasBasic := r.BasicAuth()
	if !hasBasic || clientID == "" {
		clientID = r.FormValue("client_id")
		clientSecret = r.FormValue("client_secret")
	}

	if clientID != "" && s.store != nil {
		client, err := s.store.GetClient(r.Context(), clientID)
		if err != nil || client == nil || (!client.IsPublic && !client.ValidateSecret(clientSecret)) {
			WriteError(w, ErrInvalidClient.WithDescription("client authentication failed"))
			return
		}
	}

	tokenStr := r.FormValue("token")
	if tokenStr == "" {
		WriteError(w, ErrInvalidRequest.WithDescription("token is required"))
		return
	}

	tokenTypeHint := r.FormValue("token_type_hint")

	if s.store != nil {
		if tokenTypeHint == "refresh_token" {
			_ = s.store.RevokeRefreshToken(r.Context(), tokenStr)
			_ = s.store.RevokeAccessToken(r.Context(), tokenStr)
		} else if tokenTypeHint == "access_token" {
			_ = s.store.RevokeAccessToken(r.Context(), tokenStr)
			_ = s.store.RevokeRefreshToken(r.Context(), tokenStr)
		} else {
			_ = s.store.RevokeAccessToken(r.Context(), tokenStr)
			_ = s.store.RevokeRefreshToken(r.Context(), tokenStr)
		}

		if s.config.TokenValidator != nil {
			if claims, err := s.config.TokenValidator.ValidateAccessToken(r.Context(), tokenStr); err == nil && claims != nil && claims.ID != "" {
				_ = s.store.RevokeAccessToken(r.Context(), claims.ID)
			}
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
}
