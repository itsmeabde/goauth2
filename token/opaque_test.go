package token_test

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"testing"
	"time"

	"github.com/itsmeabde/goauth2/token"
)

func TestOpaqueEngine_GenerateAccessToken(t *testing.T) {
	ctx := context.Background()
	engine := token.NewOpaqueEngine(32)

	data := &token.TokenData{
		ClientID:  "client-1",
		UserID:    "user-1",
		Scope:     "read write",
		ExpiresIn: 1 * time.Hour,
	}

	tok1, tokID1, err := engine.GenerateAccessToken(ctx, data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if tok1 == "" || tokID1 == "" {
		t.Fatalf("expected non-empty token and tokenID, got tok=%q tokID=%q", tok1, tokID1)
	}
	if tok1 != tokID1 {
		t.Errorf("expected token and tokenID to match for opaque token, got tok=%q tokID=%q", tok1, tokID1)
	}

	// Verify entropy / uniqueness
	tok2, tokID2, err := engine.GenerateAccessToken(ctx, data)
	if err != nil {
		t.Fatalf("unexpected error on second token: %v", err)
	}
	if tok1 == tok2 {
		t.Errorf("expected distinct tokens, got collision: %s", tok1)
	}
	if tokID1 == tokID2 {
		t.Errorf("expected distinct tokenIDs, got collision: %s", tokID1)
	}

	// Verify decodeable as base64 URL unpadded
	decoded, err := base64.RawURLEncoding.DecodeString(tok1)
	if err != nil {
		t.Fatalf("token is not valid base64url: %v", err)
	}
	if len(decoded) != 32 {
		t.Errorf("expected 32 decoded bytes, got %d", len(decoded))
	}
}

func TestOpaqueEngine_GenerateRefreshToken(t *testing.T) {
	ctx := context.Background()
	engine := token.NewOpaqueEngine(32)

	data := &token.TokenData{
		ClientID:  "client-1",
		UserID:    "user-1",
		Scope:     "offline_access",
		ExpiresIn: 24 * time.Hour,
	}

	refTok1, err := engine.GenerateRefreshToken(ctx, data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if refTok1 == "" {
		t.Fatalf("expected non-empty refresh token")
	}

	refTok2, err := engine.GenerateRefreshToken(ctx, data)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if refTok1 == refTok2 {
		t.Errorf("expected unique refresh tokens")
	}
}

func TestOpaqueEngine_DefaultByteLength(t *testing.T) {
	ctx := context.Background()
	// Test <= 0 falls back to default (32 bytes)
	engine := token.NewOpaqueEngine(0)

	tok, _, err := engine.GenerateAccessToken(ctx, &token.TokenData{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		t.Fatalf("failed to decode base64: %v", err)
	}
	if len(decoded) != 32 {
		t.Errorf("expected default 32 bytes, got %d", len(decoded))
	}
}

func TestOpaqueEngine_CustomByteLength(t *testing.T) {
	ctx := context.Background()
	engine := token.NewOpaqueEngine(64)

	tok, _, err := engine.GenerateAccessToken(ctx, &token.TokenData{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil {
		t.Fatalf("failed to decode base64: %v", err)
	}
	if len(decoded) != 64 {
		t.Errorf("expected 64 bytes, got %d", len(decoded))
	}
}

func TestOpaqueEngine_GenerateRandomHex(t *testing.T) {
	engine := token.NewOpaqueEngine(32)
	hexStr, err := engine.GenerateRandomHex(16)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	decoded, err := hex.DecodeString(hexStr)
	if err != nil {
		t.Fatalf("invalid hex string: %v", err)
	}
	if len(decoded) != 16 {
		t.Errorf("expected 16 decoded bytes, got %d", len(decoded))
	}
}
