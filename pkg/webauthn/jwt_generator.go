// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package webauthn

import (
	"context"
	"crypto"
	"encoding/base64"
	"reflect"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/golang-jwt/jwt/v5"
	xkmsjwt "github.com/jeremyhahn/go-xkms/pkg/encoding/jwt"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// DefaultJWTGenerator generates JWT tokens for authenticated WebAuthn users.
type DefaultJWTGenerator struct {
	// key is the handle of the key that signs tokens
	key crypto.Signer
	// keyAttrs name the signature algorithm of key; the generator's own copy
	keyAttrs *types.KeyAttributes
	// publicKey is the key used to verify tokens (for validation)
	publicKey crypto.PublicKey
	// issuer is the JWT issuer claim
	issuer string
	// audience is the JWT audience claim
	audience []string
	// expiresIn is how long tokens are valid
	expiresIn time.Duration
	// keyID is the key identifier for the kid header
	keyID string
	// signer is the JWT signer
	signer *xkmsjwt.Signer
}

// JWTGeneratorConfig contains configuration for the JWT generator.
type JWTGeneratorConfig struct {
	// Signer is the handle of the key that signs tokens (required); an RSA key
	// has 2048 bits or more
	Signer crypto.Signer
	// KeyAttributes name the signature algorithm of Signer (required); an
	// algorithm no JWT carries, or one Signer's key cannot make, is refused.
	// They are copied: a later change to them has no effect
	KeyAttributes *types.KeyAttributes
	// PublicKey is the key used to verify tokens (optional, Signer's public key if not set)
	PublicKey crypto.PublicKey
	// Issuer is the JWT issuer claim (default: "go-xkms")
	Issuer string
	// Audience is the JWT audience claim (default: ["go-xkms"])
	Audience []string
	// ExpiresIn is how long tokens are valid (default: 1 hour)
	ExpiresIn time.Duration
	// KeyID is the key identifier for the kid header (optional)
	KeyID string
}

// NewDefaultJWTGenerator creates a new JWT generator with the given configuration.
func NewDefaultJWTGenerator(config *JWTGeneratorConfig) (*DefaultJWTGenerator, error) {
	if config == nil {
		return nil, &errs.Message{Msg: "config is required"}
	}
	if isNilSigner(config.Signer) {
		return nil, &errs.Message{Msg: "signer is required"}
	}
	// The generator keeps its own copy of what selects the algorithm, taken
	// before the check: a later change to the caller's attributes cannot
	// change what tokens are signed with.
	var keyAttrs *types.KeyAttributes
	if config.KeyAttributes != nil {
		keyAttrs = &types.KeyAttributes{
			SignatureAlgorithm: config.KeyAttributes.SignatureAlgorithm,
			Hash:               config.KeyAttributes.Hash,
		}
	}
	method, err := xkmsjwt.NewSigningMethodSigner(keyAttrs)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "key attributes cannot sign a token", Err: err}
	}
	signerPublic := config.Signer.Public()
	if err := method.CheckKey(signerPublic); err != nil {
		return nil, &errs.Wrapped{Msg: "signer does not fit the key attributes", Err: err}
	}

	// Set defaults
	issuer := config.Issuer
	if issuer == "" {
		issuer = "go-xkms"
	}

	audience := config.Audience
	if len(audience) == 0 {
		audience = []string{"go-xkms"}
	}

	expiresIn := config.ExpiresIn
	if expiresIn == 0 {
		expiresIn = time.Hour
	}

	publicKey := config.PublicKey
	if publicKey == nil {
		publicKey = signerPublic
	}

	return &DefaultJWTGenerator{
		key:       config.Signer,
		keyAttrs:  keyAttrs,
		publicKey: publicKey,
		issuer:    issuer,
		audience:  audience,
		expiresIn: expiresIn,
		keyID:     config.KeyID,
		signer:    xkmsjwt.NewSigner(),
	}, nil
}

// isNilSigner reports whether signer is nil or holds a nil key, such as a nil
// *ecdsa.PrivateKey, whose Public method would panic.
func isNilSigner(signer crypto.Signer) bool {
	if signer == nil {
		return true
	}
	switch v := reflect.ValueOf(signer); v.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return v.IsNil()
	default:
		return false
	}
}

// GenerateToken creates a JWT for the authenticated user.
func (g *DefaultJWTGenerator) GenerateToken(ctx context.Context, user User) (string, error) {
	now := time.Now()

	claims := jwt.MapClaims{
		"iss": g.issuer,
		"aud": g.audience,
		"sub": base64.RawURLEncoding.EncodeToString(user.WebAuthnID()),
		"iat": now.Unix(),
		"exp": now.Add(g.expiresIn).Unix(),
		"nbf": now.Unix(),
		// Custom claims
		"name":     user.WebAuthnDisplayName(),
		"username": user.WebAuthnName(),
	}

	// The email login key rides as its own claim so the JWT authenticator
	// can surface it on the identity; a user without one gets no claim.
	if email := user.Email(); email != "" {
		claims["email"] = email
	}

	// Roles are the bound go-qrdb user's role IDs, in the roles claim the
	// token issuer and the JWT authenticator use.
	if holder, ok := user.(RoleIDHolder); ok {
		if roleIDs := holder.RoleIDs(); len(roleIDs) > 0 {
			claims["roles"] = roleIDs
		}
	}

	if g.keyID != "" {
		return g.signer.SignWithSignerAndKID(g.key, claims, g.keyAttrs, g.keyID)
	}

	return g.signer.SignWithSigner(g.key, claims, g.keyAttrs)
}

// VerifyToken verifies a JWT and returns the claims.
func (g *DefaultJWTGenerator) VerifyToken(tokenString string) (jwt.MapClaims, error) {
	if g.publicKey == nil {
		return nil, &errs.Message{Msg: "public key not available for verification"}
	}

	verifier := xkmsjwt.NewVerifier()
	opts := &xkmsjwt.VerifyOptions{
		ValidateIssuer:   true,
		ExpectedIssuer:   g.issuer,
		ValidateAudience: len(g.audience) > 0,
		ExpectedAudience: g.audience[0],
		ValidateExpiry:   true,
	}

	token, err := verifier.VerifyWithOptions(tokenString, g.publicKey, opts)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "token verification failed", Err: err}
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, &errs.Message{Msg: "invalid claims type"}
	}

	return claims, nil
}

// PublicKey returns the public key for token verification.
func (g *DefaultJWTGenerator) PublicKey() crypto.PublicKey {
	return g.publicKey
}

// Issuer returns the configured issuer.
func (g *DefaultJWTGenerator) Issuer() string {
	return g.issuer
}

// Audience returns the configured audience.
func (g *DefaultJWTGenerator) Audience() []string {
	return g.audience
}

// ExpiresIn returns the token expiration duration.
func (g *DefaultJWTGenerator) ExpiresIn() time.Duration {
	return g.expiresIn
}
