package token_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/itsmeabde/goauth2/token"
)

func TestJWTEngine_HMAC(t *testing.T) {
	ctx := context.Background()
	secret := []byte("super-secret-key-32-bytes-long!")
	engine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     secret,
		Issuer:        "https://auth.example.com",
		Audience:      []string{"https://api.example.com"},
		KeyID:         "key-1",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	data := &token.TokenData{
		ClientID:  "client-1",
		UserID:    "user-1",
		Scope:     "read write",
		ExpiresIn: 1 * time.Hour,
		CustomClaims: map[string]any{
			"role":   "admin",
			"org_id": "org-456",
		},
	}

	tok, tokenID, err := engine.GenerateAccessToken(ctx, data)
	if err != nil || tok == "" || tokenID == "" {
		t.Fatalf("failed to generate jwt: %v", err)
	}

	// Verify Refresh Token generation via JWT engine
	refTok, err := engine.GenerateRefreshToken(ctx, data)
	if err != nil || refTok == "" {
		t.Fatalf("failed to generate refresh token: %v", err)
	}

	claims, err := engine.ValidateAccessToken(ctx, tok)
	if err != nil {
		t.Fatalf("failed to validate jwt: %v", err)
	}

	if claims.ClientID != "client-1" || claims.UserID != "user-1" || claims.Scope != "read write" {
		t.Errorf("claims mismatch: %+v", claims)
	}
	if claims.ID != tokenID {
		t.Errorf("expected jti %q, got %q", tokenID, claims.ID)
	}
	if claims.Issuer != "https://auth.example.com" {
		t.Errorf("expected issuer %q, got %q", "https://auth.example.com", claims.Issuer)
	}
	if claims.CustomClaims["role"] != "admin" || claims.CustomClaims["org_id"] != "org-456" {
		t.Errorf("custom claims mismatch: %+v", claims.CustomClaims)
	}

	// Tampered token test (wrong signature)
	wrongEngine, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("wrong-secret-key-32-bytes-long!!"),
		Issuer:        "https://auth.example.com",
	})
	_, err = wrongEngine.ValidateAccessToken(ctx, tok)
	if err == nil {
		t.Fatalf("expected error validating with wrong key")
	}
	if !errors.Is(err, token.ErrInvalidSignature) && !errors.Is(err, token.ErrInvalidToken) {
		t.Errorf("expected ErrInvalidSignature or ErrInvalidToken, got: %v", err)
	}
}

func TestJWTEngine_HMAC_HS384_and_HS512(t *testing.T) {
	ctx := context.Background()
	secret := []byte("a-very-long-secret-key-for-hmac-sha-tests-1234567890!")

	for _, method := range []token.SigningMethod{token.HS384, token.HS512} {
		t.Run(string(method), func(t *testing.T) {
			engine, err := token.NewJWTEngine(token.JWTConfig{
				SigningMethod: method,
				SecretKey:     secret,
				Issuer:        "https://auth.example.com",
			})
			if err != nil {
				t.Fatalf("failed to create jwt engine: %v", err)
			}

			data := &token.TokenData{
				ClientID:  "client-hs",
				UserID:    "user-hs",
				Scope:     "openid profile",
				ExpiresIn: 30 * time.Minute,
			}

			tok, tokID, err := engine.GenerateAccessToken(ctx, data)
			if err != nil || tok == "" || tokID == "" {
				t.Fatalf("failed to generate token: %v", err)
			}

			claims, err := engine.ValidateAccessToken(ctx, tok)
			if err != nil {
				t.Fatalf("failed to validate token: %v", err)
			}
			if claims.ClientID != "client-hs" || claims.UserID != "user-hs" {
				t.Errorf("claims mismatch: %+v", claims)
			}
		})
	}
}

func TestJWTEngine_ClientCredentialsSubject(t *testing.T) {
	ctx := context.Background()
	engine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("secret-key-for-client-credentials!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create jwt engine: %v", err)
	}

	// Client credentials has no UserID
	data := &token.TokenData{
		ClientID:  "m2m-client",
		Scope:     "analytics:read",
		ExpiresIn: 1 * time.Hour,
	}

	tok, _, err := engine.GenerateAccessToken(ctx, data)
	if err != nil {
		t.Fatalf("failed to generate: %v", err)
	}

	claims, err := engine.ValidateAccessToken(ctx, tok)
	if err != nil {
		t.Fatalf("failed to validate: %v", err)
	}
	if claims.Subject != "m2m-client" {
		t.Errorf("expected Subject to be ClientID 'm2m-client', got %q", claims.Subject)
	}
	if claims.ClientID != "m2m-client" {
		t.Errorf("expected ClientID to be 'm2m-client', got %q", claims.ClientID)
	}
	if claims.UserID != "" {
		t.Errorf("expected UserID to be empty for client credentials grant, got %q", claims.UserID)
	}
}

func TestJWTEngine_AudienceValidation(t *testing.T) {
	ctx := context.Background()
	secret := []byte("secret-key-for-audience-tests!!")

	engineValidAud, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     secret,
		Audience:      []string{"https://api.example.com"},
	})

	engineMismatchAud, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     secret,
		Audience:      []string{"https://wrong-api.example.com"},
	})

	tok, _, err := engineValidAud.GenerateAccessToken(ctx, &token.TokenData{ClientID: "c1", UserID: "u1"})
	if err != nil {
		t.Fatalf("failed to generate: %v", err)
	}

	// Validate with matching audience engine
	_, err = engineValidAud.ValidateAccessToken(ctx, tok)
	if err != nil {
		t.Fatalf("failed to validate with matching audience: %v", err)
	}

	// Validate with mismatched audience engine
	_, err = engineMismatchAud.ValidateAccessToken(ctx, tok)
	if err == nil {
		t.Fatalf("expected error validating with mismatched audience")
	}
	if !errors.Is(err, token.ErrInvalidAudience) && !errors.Is(err, token.ErrInvalidToken) {
		t.Errorf("expected ErrInvalidAudience, got: %v", err)
	}
}

func TestJWTEngine_RSA(t *testing.T) {
	ctx := context.Background()

	// Generate RSA key pair
	rsaPrivKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate rsa key: %v", err)
	}

	for _, method := range []token.SigningMethod{token.RS256, token.RS384, token.RS512} {
		t.Run(string(method), func(t *testing.T) {
			engine, err := token.NewJWTEngine(token.JWTConfig{
				SigningMethod: method,
				PrivateKey:    rsaPrivKey,
				PublicKey:     &rsaPrivKey.PublicKey,
				Issuer:        "https://rsa.auth.example.com",
			})
			if err != nil {
				t.Fatalf("failed to create rsa jwt engine: %v", err)
			}

			data := &token.TokenData{
				ClientID:  "client-rsa",
				UserID:    "user-rsa",
				Scope:     "read",
				ExpiresIn: 10 * time.Minute,
			}

			tok, tokID, err := engine.GenerateAccessToken(ctx, data)
			if err != nil || tok == "" || tokID == "" {
				t.Fatalf("failed to generate rsa token: %v", err)
			}

			claims, err := engine.ValidateAccessToken(ctx, tok)
			if err != nil {
				t.Fatalf("failed to validate rsa token: %v", err)
			}
			if claims.ClientID != "client-rsa" || claims.UserID != "user-rsa" {
				t.Errorf("claims mismatch: %+v", claims)
			}

			// Verify public-key-only validator
			verifierEngine, err := token.NewJWTEngine(token.JWTConfig{
				SigningMethod: method,
				PublicKey:     &rsaPrivKey.PublicKey,
				Issuer:        "https://rsa.auth.example.com",
			})
			if err != nil {
				t.Fatalf("failed to create public key validator: %v", err)
			}
			vClaims, err := verifierEngine.ValidateAccessToken(ctx, tok)
			if err != nil {
				t.Fatalf("failed to validate with public key engine: %v", err)
			}
			if vClaims.ClientID != "client-rsa" {
				t.Errorf("verifier claims mismatch: %+v", vClaims)
			}

			// Public key only engine cannot generate
			_, _, err = verifierEngine.GenerateAccessToken(ctx, data)
			if err == nil {
				t.Errorf("expected error when generating token with public-key-only engine")
			}
		})
	}
}

func TestJWTEngine_RSA_PEM(t *testing.T) {
	ctx := context.Background()
	privKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}

	privDER := x509.MarshalPKCS1PrivateKey(privKey)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: privDER})

	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal pub key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Test PEM []byte and PEM string
	engine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.RS256,
		PrivateKey:    string(privPEM),
		PublicKey:     string(pubPEM),
		Issuer:        "https://pem.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create engine with PEM string keys: %v", err)
	}

	tok, _, err := engine.GenerateAccessToken(ctx, &token.TokenData{ClientID: "c1", UserID: "u1"})
	if err != nil {
		t.Fatalf("failed to generate: %v", err)
	}
	claims, err := engine.ValidateAccessToken(ctx, tok)
	if err != nil {
		t.Fatalf("failed to validate: %v", err)
	}
	if claims.ClientID != "c1" || claims.UserID != "u1" {
		t.Errorf("claims mismatch: %+v", claims)
	}
}

func TestJWTEngine_ECDSA(t *testing.T) {
	ctx := context.Background()

	curves := []struct {
		method token.SigningMethod
		curve  elliptic.Curve
	}{
		{token.ES256, elliptic.P256()},
		{token.ES384, elliptic.P384()},
		{token.ES512, elliptic.P521()},
	}

	for _, tc := range curves {
		t.Run(string(tc.method), func(t *testing.T) {
			ecPrivKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			if err != nil {
				t.Fatalf("failed to generate ecdsa key: %v", err)
			}

			engine, err := token.NewJWTEngine(token.JWTConfig{
				SigningMethod: tc.method,
				PrivateKey:    ecPrivKey,
				Issuer:        "https://ecdsa.auth.example.com",
			})
			if err != nil {
				t.Fatalf("failed to create ecdsa engine: %v", err)
			}

			data := &token.TokenData{
				ClientID:  "client-ec",
				UserID:    "user-ec",
				Scope:     "admin",
				ExpiresIn: 15 * time.Minute,
			}

			tok, tokID, err := engine.GenerateAccessToken(ctx, data)
			if err != nil || tok == "" || tokID == "" {
				t.Fatalf("failed to generate ecdsa token: %v", err)
			}

			claims, err := engine.ValidateAccessToken(ctx, tok)
			if err != nil {
				t.Fatalf("failed to validate ecdsa token: %v", err)
			}
			if claims.ClientID != "client-ec" || claims.UserID != "user-ec" {
				t.Errorf("claims mismatch: %+v", claims)
			}

			// Public-key only engine for ECDSA
			verifier, err := token.NewJWTEngine(token.JWTConfig{
				SigningMethod: tc.method,
				PublicKey:     &ecPrivKey.PublicKey,
				Issuer:        "https://ecdsa.auth.example.com",
			})
			if err != nil {
				t.Fatalf("failed to create public key validator: %v", err)
			}
			vClaims, err := verifier.ValidateAccessToken(ctx, tok)
			if err != nil || vClaims.UserID != "user-ec" {
				t.Fatalf("failed to validate with ecdsa public key validator: %v", err)
			}

			_, _, err = verifier.GenerateAccessToken(ctx, data)
			if err == nil {
				t.Errorf("expected error generating token with public-key only ECDSA engine")
			}
		})
	}
}

func TestJWTEngine_ECDSA_PEM(t *testing.T) {
	ctx := context.Background()
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate ecdsa key: %v", err)
	}

	privDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		t.Fatalf("failed to marshal ec priv key: %v", err)
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER})

	pubDER, err := x509.MarshalPKIXPublicKey(&privKey.PublicKey)
	if err != nil {
		t.Fatalf("failed to marshal ec pub key: %v", err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})

	// Test []byte and string PEM
	engine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.ES256,
		PrivateKey:    privPEM,
		PublicKey:     pubPEM,
	})
	if err != nil {
		t.Fatalf("failed to create engine with ECDSA PEM: %v", err)
	}

	tok, _, err := engine.GenerateAccessToken(ctx, &token.TokenData{ClientID: "ec-pem", UserID: "u-ec"})
	if err != nil {
		t.Fatalf("failed to generate: %v", err)
	}
	claims, err := engine.ValidateAccessToken(ctx, tok)
	if err != nil {
		t.Fatalf("failed to validate: %v", err)
	}
	if claims.ClientID != "ec-pem" || claims.UserID != "u-ec" {
		t.Errorf("claims mismatch: %+v", claims)
	}

	// String format PEM test
	strEngine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.ES256,
		PrivateKey:    string(privPEM),
		PublicKey:     string(pubPEM),
	})
	if err != nil {
		t.Fatalf("failed to create engine with ECDSA string PEM: %v", err)
	}
	_, err = strEngine.ValidateAccessToken(ctx, tok)
	if err != nil {
		t.Fatalf("failed to validate with string PEM engine: %v", err)
	}
}

func TestTokenClaims_UnmarshalJSON_TopLevelCustomClaims(t *testing.T) {
	rawJSON := `{
		"iss": "https://auth.example.com",
		"sub": "user-custom",
		"client_id": "client-custom",
		"scope": "read write",
		"department": "engineering",
		"tenant_id": 12345
	}`

	var claims token.TokenClaims
	if err := json.Unmarshal([]byte(rawJSON), &claims); err != nil {
		t.Fatalf("failed to unmarshal: %v", err)
	}

	if claims.UserID != "user-custom" {
		t.Errorf("expected UserID to default to sub 'user-custom', got %q", claims.UserID)
	}
	if claims.ClientID != "client-custom" {
		t.Errorf("expected ClientID 'client-custom', got %q", claims.ClientID)
	}
	if claims.CustomClaims["department"] != "engineering" {
		t.Errorf("expected department 'engineering', got %v", claims.CustomClaims["department"])
	}
	if claims.CustomClaims["tenant_id"] != float64(12345) {
		t.Errorf("expected tenant_id 12345, got %v", claims.CustomClaims["tenant_id"])
	}
}

func TestJWTEngine_ExpiredToken(t *testing.T) {
	ctx := context.Background()
	engine, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("secret-key-for-expiration-tests!"),
		Issuer:        "https://auth.example.com",
	})
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}

	data := &token.TokenData{
		ClientID:  "client-exp",
		UserID:    "user-exp",
		ExpiresIn: -1 * time.Minute, // already expired
	}

	tok, _, err := engine.GenerateAccessToken(ctx, data)
	if err != nil {
		t.Fatalf("failed to generate token: %v", err)
	}

	_, err = engine.ValidateAccessToken(ctx, tok)
	if err == nil {
		t.Fatalf("expected error for expired token, got nil")
	}
	if !errors.Is(err, token.ErrExpiredToken) {
		t.Errorf("expected ErrExpiredToken, got: %v", err)
	}
}

func TestJWTEngine_InvalidIssuer(t *testing.T) {
	ctx := context.Background()
	engine1, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("same-secret-different-issuers!!"),
		Issuer:        "https://issuer1.example.com",
	})

	engine2, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("same-secret-different-issuers!!"),
		Issuer:        "https://issuer2.example.com",
	})

	tok, _, err := engine1.GenerateAccessToken(ctx, &token.TokenData{ClientID: "c1", UserID: "u1"})
	if err != nil {
		t.Fatalf("failed to generate: %v", err)
	}

	_, err = engine2.ValidateAccessToken(ctx, tok)
	if err == nil {
		t.Fatalf("expected error for issuer mismatch")
	}
	if !errors.Is(err, token.ErrInvalidIssuer) && !errors.Is(err, token.ErrInvalidToken) {
		t.Errorf("expected ErrInvalidIssuer or ErrInvalidToken, got: %v", err)
	}
}

func TestJWTEngine_InvalidTokenString(t *testing.T) {
	ctx := context.Background()
	engine, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("secret-key-for-invalid-tests!!!!"),
	})

	testCases := []string{
		"",
		"not-a-jwt",
		"header.payload",
		"invalid.base64.signature",
	}

	for _, tc := range testCases {
		_, err := engine.ValidateAccessToken(ctx, tc)
		if err == nil {
			t.Errorf("expected error for invalid token string %q, got nil", tc)
		}
	}
}

func TestJWTEngine_ValidationErrors_Config(t *testing.T) {
	// Unknown signing method
	_, err := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: "UNKNOWN",
	})
	if err == nil {
		t.Errorf("expected error for unknown signing method")
	}

	// Missing secret for HMAC
	for _, m := range []token.SigningMethod{token.HS256, token.HS384, token.HS512} {
		_, err = token.NewJWTEngine(token.JWTConfig{
			SigningMethod: m,
		})
		if err == nil {
			t.Errorf("expected error for missing secret key on %s", m)
		}
	}

	// Missing key for RSA
	for _, m := range []token.SigningMethod{token.RS256, token.RS384, token.RS512} {
		_, err = token.NewJWTEngine(token.JWTConfig{
			SigningMethod: m,
		})
		if err == nil {
			t.Errorf("expected error for missing RSA key on %s", m)
		}
	}

	// Missing key for ECDSA
	for _, m := range []token.SigningMethod{token.ES256, token.ES384, token.ES512} {
		_, err = token.NewJWTEngine(token.JWTConfig{
			SigningMethod: m,
		})
		if err == nil {
			t.Errorf("expected error for missing ECDSA key on %s", m)
		}
	}

	// Invalid key type for RSA
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.RS256,
		PrivateKey:    12345,
	})
	if err == nil {
		t.Errorf("expected error for invalid RSA private key type")
	}
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.RS256,
		PublicKey:     12345,
	})
	if err == nil {
		t.Errorf("expected error for invalid RSA public key type")
	}

	// Invalid PEM bytes for RSA
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.RS256,
		PrivateKey:    []byte("invalid pem"),
	})
	if err == nil {
		t.Errorf("expected error for invalid RSA PEM")
	}
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.RS256,
		PublicKey:     []byte("invalid pem"),
	})
	if err == nil {
		t.Errorf("expected error for invalid RSA public PEM")
	}

	// Invalid key type for ECDSA
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.ES256,
		PrivateKey:    12345,
	})
	if err == nil {
		t.Errorf("expected error for invalid ECDSA private key type")
	}
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.ES256,
		PublicKey:     12345,
	})
	if err == nil {
		t.Errorf("expected error for invalid ECDSA public key type")
	}

	// Invalid PEM bytes for ECDSA
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.ES256,
		PrivateKey:    []byte("invalid pem"),
	})
	if err == nil {
		t.Errorf("expected error for invalid ECDSA PEM")
	}
	_, err = token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.ES256,
		PublicKey:     []byte("invalid pem"),
	})
	if err == nil {
		t.Errorf("expected error for invalid ECDSA public PEM")
	}
}

func TestJWTEngine_AlgorithmMismatch(t *testing.T) {
	ctx := context.Background()

	// Engine configured for HS256
	engineHS, _ := token.NewJWTEngine(token.JWTConfig{
		SigningMethod: token.HS256,
		SecretKey:     []byte("secret-key-12345678901234567890!"),
	})

	// Manually create an unsigned / "none" alg token
	noneToken := jwt.NewWithClaims(jwt.SigningMethodNone, &token.TokenClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject: "test",
		},
	})
	noneStr, err := noneToken.SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatalf("failed to create none token: %v", err)
	}

	_, err = engineHS.ValidateAccessToken(ctx, noneStr)
	if err == nil {
		t.Fatalf("expected algorithm mismatch error, got nil")
	}
}
