package goauth2

import (
	"log/slog"
	"net/http"
	"time"

	"github.com/itsmeabde/goauth2/storage"
	"github.com/itsmeabde/goauth2/token"
)

// UserAuthenticator is a function that extracts or authenticates a user from an HTTP request.
// If specified, HandleAuthorize will use it to determine the user ID when handling authorization requests.
type UserAuthenticator func(r *http.Request) (userID string, err error)

// Config holds the configuration options for the OAuth2 Authorization Server.
type Config struct {
	Store              storage.Store
	TokenGenerator     token.TokenGenerator
	TokenValidator     token.TokenValidator
	AccessTokenTTL     time.Duration
	RefreshTokenTTL    time.Duration
	AuthCodeTTL        time.Duration
	RotateRefreshToken bool
	UserAuthenticator  UserAuthenticator
	Logger             *slog.Logger
}
