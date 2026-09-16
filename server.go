package goauth2

import (
	"context"
	"crypto/rand"
	"encoding/base64"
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

func (s *Server) logError(ctx context.Context, msg string, err error, args ...any) {
	if s.config.Logger != nil && err != nil {
		allArgs := append([]any{"error", err}, args...)
		s.config.Logger.ErrorContext(ctx, msg, allArgs...)
	}
}

func (s *Server) logInfo(ctx context.Context, msg string, args ...any) {
	if s.config.Logger != nil {
		s.config.Logger.InfoContext(ctx, msg, args...)
	}
}

// parsePostForm validates POST method, Content-Type, limits body size to 1 MB, and parses form data.
func parsePostForm(w http.ResponseWriter, r *http.Request) error {
	if r.Method != http.MethodPost {
		return ErrInvalidRequest.WithDescription("method must be POST")
	}

	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "application/x-www-form-urlencoded") {
		return ErrInvalidRequest.WithDescription("Content-Type must be application/x-www-form-urlencoded")
	}

	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB cap
	if err := r.ParseForm(); err != nil {
		return ErrInvalidRequest.WithDescription("failed to parse request form")
	}

	return nil
}

// extractAndAuthenticateClient extracts and validates client credentials from Basic Auth or Form,
// rejecting multiple auth methods per RFC 6749 §2.3.1.
func (s *Server) extractAndAuthenticateClient(r *http.Request) (*storage.Client, error) {
	clientID, clientSecret, hasBasic := r.BasicAuth()
	formClientID := r.FormValue("client_id")
	formClientSecret := r.FormValue("client_secret")

	// RFC 6749 §2.3.1: The client MUST NOT use more than one authentication method in each request.
	if hasBasic && formClientSecret != "" {
		return nil, ErrInvalidRequest.WithDescription("multiple client authentication methods used")
	}
	if hasBasic && formClientID != "" && clientID != formClientID {
		return nil, ErrInvalidRequest.WithDescription("multiple client credentials provided")
	}

	if !hasBasic || clientID == "" {
		clientID = formClientID
		clientSecret = formClientSecret
	}

	if clientID == "" {
		return nil, ErrInvalidClient.WithDescription("client authentication required")
	}

	if s.store == nil {
		return nil, ErrServerError.WithDescription("storage not configured")
	}

	client, err := s.store.GetClient(r.Context(), clientID)
	if err != nil || client == nil {
		return nil, ErrInvalidClient.WithDescription("invalid client")
	}

	if !client.IsPublic && !client.ValidateSecret(clientSecret) {
		return nil, ErrInvalidClient.WithDescription("client authentication failed")
	}

	return client, nil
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
		s.logError(r.Context(), "authorize request validation failed", err)
		WriteError(w, err)
		return
	}

	var userID string
	if s.config.UserAuthenticator != nil {
		uid, err := s.config.UserAuthenticator(r)
		if err != nil {
			s.logError(r.Context(), "user authenticator failed", err)
			WriteError(w, err)
			return
		}
		userID = uid
	} else if uid, ok := GetUserIDFromContext(r.Context()); ok {
		userID = uid
	}

	if userID == "" {
		s.logInfo(r.Context(), "authorize request failed: unauthenticated user", "client_id", authReq.ClientID)
		WriteError(w, ErrInvalidRequest.WithDescription("user authentication required"))
		return
	}

	if err := s.FinishAuthorize(w, r, authReq, userID, authReq.Scope); err != nil {
		s.logError(r.Context(), "failed to finish authorize", err, "client_id", authReq.ClientID, "user_id", userID)
		WriteError(w, err)
		return
	}
}

// HandleToken handles the token issuance endpoint (/oauth/token).
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request) {
	if err := parsePostForm(w, r); err != nil {
		s.logError(r.Context(), "token request invalid form", err)
		WriteError(w, err)
		return
	}

	clientID, clientSecret, hasBasic := r.BasicAuth()
	formClientID := r.FormValue("client_id")
	formClientSecret := r.FormValue("client_secret")

	// RFC 6749 §2.3.1: The client MUST NOT use more than one authentication method in each request.
	if hasBasic && formClientSecret != "" {
		WriteError(w, ErrInvalidRequest.WithDescription("multiple client authentication methods used"))
		return
	}
	if hasBasic && formClientID != "" && clientID != formClientID {
		WriteError(w, ErrInvalidRequest.WithDescription("multiple client credentials provided"))
		return
	}

	if !hasBasic || clientID == "" {
		clientID = formClientID
		clientSecret = formClientSecret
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
		s.logInfo(r.Context(), "unsupported grant type requested", "grant_type", grantType)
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
		s.logError(r.Context(), "token grant processing failed", err, "grant_type", grantType, "client_id", clientID)
		WriteError(w, err)
		return
	}

	s.logInfo(r.Context(), "token issued successfully", "grant_type", grantType, "client_id", clientID)
	writeJSON(w, http.StatusOK, resp)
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
	if err := parsePostForm(w, r); err != nil {
		s.logError(r.Context(), "introspect invalid form", err)
		WriteError(w, err)
		return
	}

	client, err := s.extractAndAuthenticateClient(r)
	if err != nil {
		s.logError(r.Context(), "introspect client auth failed", err)
		WriteError(w, err)
		return
	}

	tokenStr := r.FormValue("token")
	if tokenStr == "" {
		WriteError(w, ErrInvalidRequest.WithDescription("token is required"))
		return
	}

	writeInactive := func() {
		writeJSON(w, http.StatusOK, IntrospectionResponse{Active: false})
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

			s.logInfo(r.Context(), "token introspected (active)", "client_id", client.ID, "token_client_id", claims.ClientID)
			writeJSON(w, http.StatusOK, resp)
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
		s.logInfo(r.Context(), "refresh token introspected (active)", "client_id", client.ID, "token_client_id", storedToken.ClientID)
		writeJSON(w, http.StatusOK, resp)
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
	s.logInfo(r.Context(), "token introspected (active)", "client_id", client.ID, "token_client_id", storedToken.ClientID)
	writeJSON(w, http.StatusOK, resp)
}

// HandleRevoke handles the token revocation endpoint (/oauth/revoke) according to RFC 7009.
func (s *Server) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	if err := parsePostForm(w, r); err != nil {
		s.logError(r.Context(), "revoke invalid form", err)
		WriteError(w, err)
		return
	}

	client, err := s.extractAndAuthenticateClient(r)
	if err != nil {
		s.logError(r.Context(), "revoke client auth failed", err)
		WriteError(w, err)
		return
	}

	tokenStr := r.FormValue("token")
	if tokenStr == "" {
		WriteError(w, ErrInvalidRequest.WithDescription("token is required"))
		return
	}

	tokenTypeHint := r.FormValue("token_type_hint")

	// RFC 7009 §2.1: The authorization server verifies whether the token was issued to the client making the revocation request.
	// If the token was not issued to the client, the authorization server SHOULD NOT revoke the token and SHOULD respond with HTTP status code 200.
	if s.store != nil {
		var targetToken *storage.Token
		if tokenTypeHint == "refresh_token" {
			if tok, err := s.store.GetTokenByRefresh(r.Context(), tokenStr); err == nil && tok != nil {
				targetToken = tok
			} else if tok, err := s.store.GetTokenByAccess(r.Context(), tokenStr); err == nil && tok != nil {
				targetToken = tok
			}
		} else {
			if tok, err := s.store.GetTokenByAccess(r.Context(), tokenStr); err == nil && tok != nil {
				targetToken = tok
			} else if tok, err := s.store.GetTokenByRefresh(r.Context(), tokenStr); err == nil && tok != nil {
				targetToken = tok
			}
		}

		var jwtClientID string
		var jwtTokenID string
		if s.config.TokenValidator != nil {
			if claims, err := s.config.TokenValidator.ValidateAccessToken(r.Context(), tokenStr); err == nil && claims != nil {
				jwtClientID = claims.ClientID
				jwtTokenID = claims.ID
			}
		}

		shouldRevoke := true
		if targetToken != nil {
			if targetToken.ClientID != client.ID {
				shouldRevoke = false
				s.logInfo(r.Context(), "revoke ignored: token issued to different client", "request_client_id", client.ID, "token_client_id", targetToken.ClientID)
			}
		} else if jwtClientID != "" {
			if jwtClientID != client.ID {
				shouldRevoke = false
				s.logInfo(r.Context(), "revoke ignored: jwt issued to different client", "request_client_id", client.ID, "jwt_client_id", jwtClientID)
			}
		}

		if shouldRevoke {
			if tokenTypeHint == "refresh_token" {
				_ = s.store.RevokeRefreshToken(r.Context(), tokenStr)
				_ = s.store.RevokeAccessToken(r.Context(), tokenStr)
			} else {
				_ = s.store.RevokeAccessToken(r.Context(), tokenStr)
				_ = s.store.RevokeRefreshToken(r.Context(), tokenStr)
			}

			if jwtTokenID != "" {
				_ = s.store.RevokeAccessToken(r.Context(), jwtTokenID)
			}
			s.logInfo(r.Context(), "token revoked successfully", "client_id", client.ID)
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(http.StatusOK)
}
