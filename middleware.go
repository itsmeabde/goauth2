package goauth2

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/golang-jwt/jwt/v5"
	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/token"
)

// BearerAuth returns an HTTP middleware that extracts and validates a Bearer access token
// from the Authorization header according to RFC 6750.
// On success, it injects the validated TokenClaims into the request context using WithClaims.
// On failure, it responds with an appropriate WWW-Authenticate header and OAuth2 error.
func BearerAuth(validator token.TokenValidator, store storage.TokenStore) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				w.Header().Set("WWW-Authenticate", "Bearer")
				WriteError(w, ErrInvalidToken.WithDescription("missing authorization header"))
				return
			}

			parts := strings.SplitN(authHeader, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="invalid authorization header format"`)
				WriteError(w, ErrInvalidToken.WithDescription("invalid authorization header format"))
				return
			}

			tokenStr := strings.TrimSpace(parts[1])

			var claims *token.TokenClaims
			if validator != nil {
				c, err := validator.ValidateAccessToken(r.Context(), tokenStr)
				if err == nil && c != nil {
					claims = c
				}
			}

			if claims != nil {
				// If claims have an ID (jti) and store is present, check revocation / expiration
				if store != nil && claims.ID != "" {
					tok, err := store.GetTokenByAccess(r.Context(), claims.ID)
					if err != nil {
						if !errors.Is(err, storage.ErrNotFound) {
							WriteError(w, ErrServerError.WithDescription("failed to verify token revocation status"))
							return
						}
					} else if tok != nil {
						if tok.IsRevoked {
							w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="token is revoked"`)
							WriteError(w, ErrInvalidToken.WithDescription("token is revoked"))
							return
						}
						if tok.IsAccessExpired() {
							w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="token is expired"`)
							WriteError(w, ErrInvalidToken.WithDescription("token is expired"))
							return
						}
					}
				}
			} else if store != nil {
				// Try looking up opaque access token directly in store
				tok, err := store.GetTokenByAccess(r.Context(), tokenStr)
				if err != nil {
					if !errors.Is(err, storage.ErrNotFound) {
						WriteError(w, ErrServerError.WithDescription("failed to verify token"))
						return
					}
				} else if tok != nil {
					if tok.IsRevoked {
						w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="token is revoked"`)
						WriteError(w, ErrInvalidToken.WithDescription("token is revoked"))
						return
					}
					if tok.IsAccessExpired() {
						w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="token is expired"`)
						WriteError(w, ErrInvalidToken.WithDescription("token is expired"))
						return
					}

					claims = &token.TokenClaims{
						ClientID: tok.ClientID,
						UserID:   tok.UserID,
						Scope:    tok.Scope,
					}
					claims.Subject = tok.UserID
					claims.ID = tok.AccessTokenID
					claims.ExpiresAt = jwt.NewNumericDate(tok.AccessExpiresAt)
					claims.IssuedAt = jwt.NewNumericDate(tok.CreatedAt)
				}
			}

			if claims == nil {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="invalid or expired token"`)
				WriteError(w, ErrInvalidToken.WithDescription("invalid or expired token"))
				return
			}

			ctx := WithClaims(r.Context(), claims)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireScope returns an HTTP middleware that verifies the authenticated token claims in context
// contain all of the specified scopes.
// If any required scope is missing, it responds with HTTP 403 Forbidden and an RFC 6750 insufficient_scope error.
func RequireScope(scopes ...string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			claims, ok := GetClaimsFromContext(r.Context())
			if !ok || claims == nil {
				w.Header().Set("WWW-Authenticate", `Bearer error="invalid_token", error_description="unauthenticated request"`)
				WriteError(w, ErrInvalidToken.WithDescription("unauthenticated request"))
				return
			}

			if len(scopes) > 0 {
				tokenScopes := strings.Fields(claims.Scope)
				scopeMap := make(map[string]bool, len(tokenScopes))
				for _, s := range tokenScopes {
					scopeMap[s] = true
				}

				for _, reqScope := range scopes {
					if !scopeMap[reqScope] {
						w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error="insufficient_scope", error_description="insufficient scope", scope="%s"`, strings.Join(scopes, " ")))
						WriteError(w, ErrInsufficientScope.WithDescription("insufficient scope"))
						return
					}
				}
			}

			next.ServeHTTP(w, r)
		})
	}
}

// RequireToken returns an HTTP middleware on Server that validates Bearer tokens
// using the server's configured TokenValidator and Store.
func (s *Server) RequireToken(next http.Handler) http.Handler {
	var validator token.TokenValidator
	var store storage.TokenStore
	if s != nil {
		validator = s.config.TokenValidator
		store = s.store
	}
	return BearerAuth(validator, store)(next)
}

// RequireTokenFunc wraps a http.HandlerFunc with the server's RequireToken middleware.
func (s *Server) RequireTokenFunc(next http.HandlerFunc) http.HandlerFunc {
	return s.RequireToken(next).ServeHTTP
}

// RequireScope returns an HTTP middleware that verifies the authenticated token claims contain
// all specified scopes.
func (s *Server) RequireScope(scopes ...string) func(http.Handler) http.Handler {
	return RequireScope(scopes...)
}

// RequireScopeFunc wraps a http.HandlerFunc with the RequireScope middleware.
func (s *Server) RequireScopeFunc(scopes ...string) func(http.HandlerFunc) http.HandlerFunc {
	mw := RequireScope(scopes...)
	return func(next http.HandlerFunc) http.HandlerFunc {
		return mw(next).ServeHTTP
	}
}
