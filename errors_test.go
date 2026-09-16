package goauth2_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/itsmeabde/goauth2"
)

func TestOAuthErrorResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	err := goauth2.ErrInvalidRequest.WithDescription("missing client_id")
	goauth2.WriteError(rec, err)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", rec.Code)
	}

	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/json;charset=UTF-8" {
		t.Errorf("expected Content-Type 'application/json;charset=UTF-8', got '%s'", contentType)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("expected Cache-Control 'no-store', got '%s'", rec.Header().Get("Cache-Control"))
	}
	if rec.Header().Get("Pragma") != "no-cache" {
		t.Errorf("expected Pragma 'no-cache', got '%s'", rec.Header().Get("Pragma"))
	}

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["error"] != "invalid_request" {
		t.Errorf("expected error invalid_request, got %s", body["error"])
	}
	if body["error_description"] != "missing client_id" {
		t.Errorf("expected error_description 'missing client_id', got %s", body["error_description"])
	}
}

func TestPredefinedErrors(t *testing.T) {
	tests := []struct {
		name       string
		err        *goauth2.OAuthError
		wantCode   string
		wantStatus int
	}{
		{"ErrInvalidRequest", goauth2.ErrInvalidRequest, "invalid_request", http.StatusBadRequest},
		{"ErrInvalidClient", goauth2.ErrInvalidClient, "invalid_client", http.StatusUnauthorized},
		{"ErrInvalidGrant", goauth2.ErrInvalidGrant, "invalid_grant", http.StatusBadRequest},
		{"ErrUnauthorizedClient", goauth2.ErrUnauthorizedClient, "unauthorized_client", http.StatusBadRequest},
		{"ErrUnsupportedGrantType", goauth2.ErrUnsupportedGrantType, "unsupported_grant_type", http.StatusBadRequest},
		{"ErrInvalidScope", goauth2.ErrInvalidScope, "invalid_scope", http.StatusBadRequest},
		{"ErrServerError", goauth2.ErrServerError, "server_error", http.StatusInternalServerError},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err.Err != tt.wantCode {
				t.Errorf("expected code %q, got %q", tt.wantCode, tt.err.Err)
			}
			if tt.err.StatusCode != tt.wantStatus {
				t.Errorf("expected status %d, got %d", tt.wantStatus, tt.err.StatusCode)
			}
		})
	}
}

func TestOAuthError_Error(t *testing.T) {
	t.Run("without description", func(t *testing.T) {
		err := goauth2.ErrInvalidRequest
		if got := err.Error(); got != "invalid_request" {
			t.Errorf("expected 'invalid_request', got %q", got)
		}
	})

	t.Run("with description", func(t *testing.T) {
		err := goauth2.ErrInvalidRequest.WithDescription("client_id required")
		if got := err.Error(); got != "invalid_request: client_id required" {
			t.Errorf("expected 'invalid_request: client_id required', got %q", got)
		}
	})
}

func TestOAuthError_WithDescription(t *testing.T) {
	base := goauth2.ErrInvalidRequest
	custom := base.WithDescription("custom message")

	if base.Description != "" {
		t.Errorf("original error description should remain empty, got %q", base.Description)
	}
	if custom.Description != "custom message" {
		t.Errorf("custom description expected 'custom message', got %q", custom.Description)
	}
	if custom.Err != base.Err || custom.StatusCode != base.StatusCode {
		t.Errorf("custom error properties do not match base: %+v vs %+v", custom, base)
	}
}

func TestOAuthError_WithURI(t *testing.T) {
	base := goauth2.ErrInvalidRequest
	custom := base.WithURI("https://example.com/error")

	if base.URI != "" {
		t.Errorf("original error URI should remain empty, got %q", base.URI)
	}
	if custom.URI != "https://example.com/error" {
		t.Errorf("custom URI expected 'https://example.com/error', got %q", custom.URI)
	}

	rec := httptest.NewRecorder()
	custom.WriteJSON(rec)

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}
	if body["error_uri"] != "https://example.com/error" {
		t.Errorf("expected error_uri 'https://example.com/error', got %s", body["error_uri"])
	}
}

func TestWriteError_OAuthError(t *testing.T) {
	rec := httptest.NewRecorder()
	goauth2.WriteError(rec, goauth2.ErrInvalidClient)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected status 401, got %d", rec.Code)
	}

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["error"] != "invalid_client" {
		t.Errorf("expected error 'invalid_client', got %s", body["error"])
	}
}

func TestWriteError_GenericError(t *testing.T) {
	rec := httptest.NewRecorder()
	genericErr := errors.New("database connection failed")
	goauth2.WriteError(rec, genericErr)

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("expected status 500, got %d", rec.Code)
	}

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["error"] != "server_error" {
		t.Errorf("expected error 'server_error', got %s", body["error"])
	}
	if body["error_description"] != "an internal server error occurred" {
		t.Errorf("expected error_description 'an internal server error occurred', got %s", body["error_description"])
	}
}

func TestWriteError_WrappedOAuthError(t *testing.T) {
	rec := httptest.NewRecorder()
	wrappedErr := fmt.Errorf("wrapper context: %w", goauth2.ErrInvalidGrant.WithDescription("code expired"))
	goauth2.WriteError(rec, wrappedErr)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected status 400, got %d", rec.Code)
	}

	var body map[string]string
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("failed to decode response: %v", err)
	}

	if body["error"] != "invalid_grant" {
		t.Errorf("expected error 'invalid_grant', got %s", body["error"])
	}
	if body["error_description"] != "code expired" {
		t.Errorf("expected error_description 'code expired', got %s", body["error_description"])
	}
}

func TestWriteError_NilError(t *testing.T) {
	rec := httptest.NewRecorder()
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("WriteError(rec, nil) panicked: %v", r)
		}
	}()

	goauth2.WriteError(rec, nil)

	if rec.Body.Len() > 0 {
		t.Errorf("expected empty body for nil error, got %q", rec.Body.String())
	}
}

