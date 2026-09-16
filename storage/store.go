package storage

import (
	"context"
	"errors"
)

// Storage error definitions.
var (
	ErrNotFound = errors.New("storage: entity not found")
	ErrExpired  = errors.New("storage: entity has expired")
)

// ClientStore defines methods for storing and retrieving OAuth 2.0 clients.
type ClientStore interface {
	GetClient(ctx context.Context, clientID string) (*Client, error)
	SaveClient(ctx context.Context, client *Client) error
}

// AuthCodeStore defines methods for storing and single-use atomic consumption of authorization codes.
type AuthCodeStore interface {
	SaveAuthCode(ctx context.Context, code *AuthCode) error
	GetAndConsumeAuthCode(ctx context.Context, code string) (*AuthCode, error)
}

// TokenStore defines methods for saving, retrieving, and revoking OAuth 2.0 tokens.
type TokenStore interface {
	SaveToken(ctx context.Context, token *Token) error
	GetTokenByAccess(ctx context.Context, accessTokenID string) (*Token, error)
	GetTokenByRefresh(ctx context.Context, refreshToken string) (*Token, error)
	RevokeAccessToken(ctx context.Context, accessTokenID string) error
	RevokeRefreshToken(ctx context.Context, refreshToken string) error
}

// Store unifies ClientStore, AuthCodeStore, and TokenStore interfaces, along with maintenance methods.
type Store interface {
	ClientStore
	AuthCodeStore
	TokenStore
	CleanExpired(ctx context.Context) (int64, error)
}
