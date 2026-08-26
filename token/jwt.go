package token

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// SigningMethod represents supported JWT signing algorithms.
type SigningMethod string

const (
	HS256 SigningMethod = "HS256"
	HS384 SigningMethod = "HS384"
	HS512 SigningMethod = "HS512"
	RS256 SigningMethod = "RS256"
	RS384 SigningMethod = "RS384"
	RS512 SigningMethod = "RS512"
	ES256 SigningMethod = "ES256"
	ES384 SigningMethod = "ES384"
	ES512 SigningMethod = "ES512"
)

// JWTConfig holds configuration for creating a JWTEngine.
type JWTConfig struct {
	SigningMethod SigningMethod
	SecretKey     []byte
	PrivateKey    any
	PublicKey     any
	Issuer        string
	Audience      []string
	KeyID         string
}

// JWTEngine generates and validates JWT tokens.
type JWTEngine struct {
	cfg          JWTConfig
	jwtMethod    jwt.SigningMethod
	signKey      any
	verifyKey    any
	opaqueEngine *OpaqueEngine
}

// NewJWTEngine creates and configures a new JWTEngine.
func NewJWTEngine(cfg JWTConfig) (*JWTEngine, error) {
	engine := &JWTEngine{
		cfg:          cfg,
		opaqueEngine: NewOpaqueEngine(32),
	}

	switch cfg.SigningMethod {
	case HS256:
		engine.jwtMethod = jwt.SigningMethodHS256
		if len(cfg.SecretKey) == 0 {
			return nil, fmt.Errorf("%w: secret key is required for HS256", ErrMissingKey)
		}
		engine.signKey = cfg.SecretKey
		engine.verifyKey = cfg.SecretKey

	case HS384:
		engine.jwtMethod = jwt.SigningMethodHS384
		if len(cfg.SecretKey) == 0 {
			return nil, fmt.Errorf("%w: secret key is required for HS384", ErrMissingKey)
		}
		engine.signKey = cfg.SecretKey
		engine.verifyKey = cfg.SecretKey

	case HS512:
		engine.jwtMethod = jwt.SigningMethodHS512
		if len(cfg.SecretKey) == 0 {
			return nil, fmt.Errorf("%w: secret key is required for HS512", ErrMissingKey)
		}
		engine.signKey = cfg.SecretKey
		engine.verifyKey = cfg.SecretKey

	case RS256, RS384, RS512:
		switch cfg.SigningMethod {
		case RS256:
			engine.jwtMethod = jwt.SigningMethodRS256
		case RS384:
			engine.jwtMethod = jwt.SigningMethodRS384
		case RS512:
			engine.jwtMethod = jwt.SigningMethodRS512
		}

		if err := engine.setupRSAKeys(cfg); err != nil {
			return nil, err
		}

	case ES256, ES384, ES512:
		switch cfg.SigningMethod {
		case ES256:
			engine.jwtMethod = jwt.SigningMethodES256
		case ES384:
			engine.jwtMethod = jwt.SigningMethodES384
		case ES512:
			engine.jwtMethod = jwt.SigningMethodES512
		}

		if err := engine.setupECDSAKeys(cfg); err != nil {
			return nil, err
		}

	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedSigningMethod, cfg.SigningMethod)
	}

	return engine, nil
}

func (e *JWTEngine) setupRSAKeys(cfg JWTConfig) error {
	if cfg.PrivateKey != nil {
		switch k := cfg.PrivateKey.(type) {
		case *rsa.PrivateKey:
			e.signKey = k
			if e.verifyKey == nil {
				e.verifyKey = &k.PublicKey
			}
		case []byte:
			parsed, err := jwt.ParseRSAPrivateKeyFromPEM(k)
			if err != nil {
				return fmt.Errorf("token: failed to parse RSA private key PEM: %w", err)
			}
			e.signKey = parsed
			if e.verifyKey == nil {
				e.verifyKey = &parsed.PublicKey
			}
		case string:
			parsed, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(k))
			if err != nil {
				return fmt.Errorf("token: failed to parse RSA private key PEM: %w", err)
			}
			e.signKey = parsed
			if e.verifyKey == nil {
				e.verifyKey = &parsed.PublicKey
			}
		default:
			return fmt.Errorf("token: unsupported RSA private key type %T", cfg.PrivateKey)
		}
	}

	if cfg.PublicKey != nil {
		switch k := cfg.PublicKey.(type) {
		case *rsa.PublicKey:
			e.verifyKey = k
		case []byte:
			parsed, err := jwt.ParseRSAPublicKeyFromPEM(k)
			if err != nil {
				return fmt.Errorf("token: failed to parse RSA public key PEM: %w", err)
			}
			e.verifyKey = parsed
		case string:
			parsed, err := jwt.ParseRSAPublicKeyFromPEM([]byte(k))
			if err != nil {
				return fmt.Errorf("token: failed to parse RSA public key PEM: %w", err)
			}
			e.verifyKey = parsed
		default:
			return fmt.Errorf("token: unsupported RSA public key type %T", cfg.PublicKey)
		}
	}

	if e.signKey == nil && e.verifyKey == nil {
		return fmt.Errorf("%w: RSA private key or public key required", ErrMissingKey)
	}

	return nil
}

func (e *JWTEngine) setupECDSAKeys(cfg JWTConfig) error {
	if cfg.PrivateKey != nil {
		switch k := cfg.PrivateKey.(type) {
		case *ecdsa.PrivateKey:
			e.signKey = k
			if e.verifyKey == nil {
				e.verifyKey = &k.PublicKey
			}
		case []byte:
			parsed, err := jwt.ParseECPrivateKeyFromPEM(k)
			if err != nil {
				return fmt.Errorf("token: failed to parse ECDSA private key PEM: %w", err)
			}
			e.signKey = parsed
			if e.verifyKey == nil {
				e.verifyKey = &parsed.PublicKey
			}
		case string:
			parsed, err := jwt.ParseECPrivateKeyFromPEM([]byte(k))
			if err != nil {
				return fmt.Errorf("token: failed to parse ECDSA private key PEM: %w", err)
			}
			e.signKey = parsed
			if e.verifyKey == nil {
				e.verifyKey = &parsed.PublicKey
			}
		default:
			return fmt.Errorf("token: unsupported ECDSA private key type %T", cfg.PrivateKey)
		}
	}

	if cfg.PublicKey != nil {
		switch k := cfg.PublicKey.(type) {
		case *ecdsa.PublicKey:
			e.verifyKey = k
		case []byte:
			parsed, err := jwt.ParseECPublicKeyFromPEM(k)
			if err != nil {
				return fmt.Errorf("token: failed to parse ECDSA public key PEM: %w", err)
			}
			e.verifyKey = parsed
		case string:
			parsed, err := jwt.ParseECPublicKeyFromPEM([]byte(k))
			if err != nil {
				return fmt.Errorf("token: failed to parse ECDSA public key PEM: %w", err)
			}
			e.verifyKey = parsed
		default:
			return fmt.Errorf("token: unsupported ECDSA public key type %T", cfg.PublicKey)
		}
	}

	if e.signKey == nil && e.verifyKey == nil {
		return fmt.Errorf("%w: ECDSA private key or public key required", ErrMissingKey)
	}

	return nil
}

// GenerateAccessToken generates and signs a JWT access token.
func (e *JWTEngine) GenerateAccessToken(ctx context.Context, data *TokenData) (string, string, error) {
	if e.signKey == nil {
		return "", "", fmt.Errorf("%w: private or secret key required for signing", ErrMissingKey)
	}

	rawID := make([]byte, 16)
	if _, err := rand.Read(rawID); err != nil {
		return "", "", fmt.Errorf("token: failed to generate token ID: %w", err)
	}
	tokenID := hex.EncodeToString(rawID)

	now := time.Now().UTC()
	expiresIn := data.ExpiresIn
	if expiresIn == 0 {
		expiresIn = 1 * time.Hour
	}

	sub := data.UserID
	if sub == "" {
		sub = data.ClientID
	}

	claims := &TokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    e.cfg.Issuer,
			Subject:   sub,
			ID:        tokenID,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(expiresIn)),
		},
		ClientID:     data.ClientID,
		UserID:       data.UserID,
		Scope:        data.Scope,
		CustomClaims: data.CustomClaims,
	}

	if len(e.cfg.Audience) > 0 {
		claims.Audience = jwt.ClaimStrings(e.cfg.Audience)
	}

	tok := jwt.NewWithClaims(e.jwtMethod, claims)
	if e.cfg.KeyID != "" {
		tok.Header["kid"] = e.cfg.KeyID
	}

	signed, err := tok.SignedString(e.signKey)
	if err != nil {
		return "", "", fmt.Errorf("token: failed to sign token: %w", err)
	}

	return signed, tokenID, nil
}

// GenerateRefreshToken generates a cryptographically random refresh token.
func (e *JWTEngine) GenerateRefreshToken(ctx context.Context, data *TokenData) (string, error) {
	return e.opaqueEngine.GenerateRefreshToken(ctx, data)
}

// ValidateAccessToken verifies and decodes a JWT access token.
func (e *JWTEngine) ValidateAccessToken(ctx context.Context, tokenString string) (*TokenClaims, error) {
	if tokenString == "" {
		return nil, ErrInvalidToken
	}

	var parserOpts []jwt.ParserOption
	parserOpts = append(parserOpts, jwt.WithValidMethods([]string{string(e.cfg.SigningMethod)}))

	if e.cfg.Issuer != "" {
		parserOpts = append(parserOpts, jwt.WithIssuer(e.cfg.Issuer))
	}
	if len(e.cfg.Audience) > 0 {
		parserOpts = append(parserOpts, jwt.WithAudience(e.cfg.Audience[0]))
	}

	claims := &TokenClaims{}
	tok, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != string(e.cfg.SigningMethod) {
			return nil, fmt.Errorf("%w: unexpected signing algorithm %s", ErrInvalidSignature, t.Method.Alg())
		}
		if e.verifyKey == nil {
			return nil, ErrMissingKey
		}
		return e.verifyKey, nil
	}, parserOpts...)

	if err != nil {
		if errors.Is(err, jwt.ErrTokenExpired) {
			return nil, fmt.Errorf("%w: %v", ErrExpiredToken, err)
		}
		if errors.Is(err, jwt.ErrTokenSignatureInvalid) || errors.Is(err, ErrInvalidSignature) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidSignature, err)
		}
		if errors.Is(err, jwt.ErrTokenInvalidIssuer) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidIssuer, err)
		}
		if errors.Is(err, jwt.ErrTokenInvalidAudience) {
			return nil, fmt.Errorf("%w: %v", ErrInvalidAudience, err)
		}
		return nil, fmt.Errorf("%w: %v", ErrInvalidToken, err)
	}

	if !tok.Valid {
		return nil, ErrInvalidToken
	}

	return claims, nil
}
