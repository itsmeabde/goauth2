package goauth2

import (
	"context"

	"github.com/itsmeabde/goauth2/token"
)

type contextKey struct {
	name string
}

var (
	claimsContextKey = &contextKey{name: "claims"}
	userContextKey   = &contextKey{name: "user_id"}
)

// WithClaims returns a new context with the provided TokenClaims attached.
func WithClaims(ctx context.Context, claims *token.TokenClaims) context.Context {
	return context.WithValue(ctx, claimsContextKey, claims)
}

// GetClaimsFromContext extracts TokenClaims from the context, if present.
func GetClaimsFromContext(ctx context.Context) (*token.TokenClaims, bool) {
	if ctx == nil {
		return nil, false
	}
	claims, ok := ctx.Value(claimsContextKey).(*token.TokenClaims)
	return claims, ok && claims != nil
}

// WithUserID returns a new context with the provided user ID attached.
func WithUserID(ctx context.Context, userID string) context.Context {
	return context.WithValue(ctx, userContextKey, userID)
}

// GetUserIDFromContext extracts the user ID from the context, if present.
func GetUserIDFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	userID, ok := ctx.Value(userContextKey).(string)
	return userID, ok && userID != ""
}
