package goauth2

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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

// writeJSON writes a JSON response with standard OAuth 2.0 headers.
func writeJSON(w http.ResponseWriter, statusCode int, v any) {
	w.Header().Set("Content-Type", "application/json;charset=UTF-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.WriteHeader(statusCode)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteJSON writes the OAuthError as an RFC 6749 JSON response.
func (e *OAuthError) WriteJSON(w http.ResponseWriter) {
	writeJSON(w, e.StatusCode, e)
}

// Predefined RFC 6749 OAuth2 standard errors.
var (
	ErrInvalidRequest       = &OAuthError{Err: "invalid_request", StatusCode: http.StatusBadRequest}
	ErrInvalidClient        = &OAuthError{Err: "invalid_client", StatusCode: http.StatusUnauthorized}
	ErrInvalidGrant         = &OAuthError{Err: "invalid_grant", StatusCode: http.StatusBadRequest}
	ErrUnauthorizedClient   = &OAuthError{Err: "unauthorized_client", StatusCode: http.StatusBadRequest}
	ErrUnsupportedGrantType = &OAuthError{Err: "unsupported_grant_type", StatusCode: http.StatusBadRequest}
	ErrInvalidScope         = &OAuthError{Err: "invalid_scope", StatusCode: http.StatusBadRequest}
	ErrInvalidToken         = &OAuthError{Err: "invalid_token", StatusCode: http.StatusUnauthorized}
	ErrInsufficientScope    = &OAuthError{Err: "insufficient_scope", StatusCode: http.StatusForbidden}
	ErrServerError          = &OAuthError{Err: "server_error", StatusCode: http.StatusInternalServerError}
)

type jsonErrorWriter interface {
	WriteJSON(w http.ResponseWriter)
}

// WriteError inspects err: if it is an *OAuthError (or wraps one), it writes it directly.
// Otherwise, it writes ErrServerError with a generic description to avoid leaking internal error details.
func WriteError(w http.ResponseWriter, err error) {
	if err == nil {
		return
	}
	var oauthErr *OAuthError
	if errors.As(err, &oauthErr) {
		oauthErr.WriteJSON(w)
		return
	}
	var writer jsonErrorWriter
	if errors.As(err, &writer) {
		writer.WriteJSON(w)
		return
	}
	ErrServerError.WithDescription("an internal server error occurred").WriteJSON(w)
}

