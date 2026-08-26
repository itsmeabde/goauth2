package token

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
)

const defaultOpaqueByteLength = 32

// OpaqueEngine generates cryptographically secure random opaque tokens.
type OpaqueEngine struct {
	byteLength int
}

// NewOpaqueEngine creates a new OpaqueEngine with specified byte length entropy.
// If byteLength <= 0, defaults to 32 bytes (256-bit entropy).
func NewOpaqueEngine(byteLength int) *OpaqueEngine {
	if byteLength <= 0 {
		byteLength = defaultOpaqueByteLength
	}
	return &OpaqueEngine{
		byteLength: byteLength,
	}
}

// GenerateRandomToken generates a cryptographically random base64url-encoded string of given byte length.
func (e *OpaqueEngine) GenerateRandomToken(byteLen int) (string, error) {
	if byteLen <= 0 {
		byteLen = e.byteLength
	}
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// GenerateRandomHex generates a cryptographically random hex-encoded string of given byte length.
func (e *OpaqueEngine) GenerateRandomHex(byteLen int) (string, error) {
	if byteLen <= 0 {
		byteLen = e.byteLength
	}
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateAccessToken produces a cryptographically secure random opaque access token.
// The token string also acts as its unique token ID.
func (e *OpaqueEngine) GenerateAccessToken(ctx context.Context, data *TokenData) (string, string, error) {
	tok, err := e.GenerateRandomToken(e.byteLength)
	if err != nil {
		return "", "", err
	}
	return tok, tok, nil
}

// GenerateRefreshToken produces a cryptographically secure random opaque refresh token.
func (e *OpaqueEngine) GenerateRefreshToken(ctx context.Context, data *TokenData) (string, error) {
	return e.GenerateRandomToken(e.byteLength)
}
