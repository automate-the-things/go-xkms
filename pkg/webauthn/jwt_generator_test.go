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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	xkmsjwt "github.com/jeremyhahn/go-xkms/pkg/encoding/jwt"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockWebAuthnUser implements the User interface for testing
type mockWebAuthnUser struct {
	id          []byte
	name        string
	displayName string
	email       string
	credentials []webauthn.Credential
	sessionData []byte
	roleIDs     []string
}

func (u *mockWebAuthnUser) WebAuthnID() []byte {
	return u.id
}

func (u *mockWebAuthnUser) WebAuthnName() string {
	return u.name
}

func (u *mockWebAuthnUser) WebAuthnDisplayName() string {
	return u.displayName
}

func (u *mockWebAuthnUser) WebAuthnIcon() string {
	return ""
}

func (u *mockWebAuthnUser) WebAuthnCredentials() []webauthn.Credential {
	return u.credentials
}

func (u *mockWebAuthnUser) RoleIDs() []string {
	return u.roleIDs
}

// claimStrings is a string slice as a decoded JSON claim holds it.
func claimStrings(ids []string) []interface{} {
	out := make([]interface{}, len(ids))
	for i, id := range ids {
		out[i] = id
	}
	return out
}

func (u *mockWebAuthnUser) AddCredential(cred *Credential) {
	u.credentials = append(u.credentials, webauthn.Credential{
		ID:              cred.ID,
		PublicKey:       cred.PublicKey,
		AttestationType: cred.AttestationType,
	})
}

func (u *mockWebAuthnUser) UpdateCredential(cred *Credential) {
	for i, c := range u.credentials {
		if string(c.ID) == string(cred.ID) {
			u.credentials[i].PublicKey = cred.PublicKey
			u.credentials[i].AttestationType = cred.AttestationType
			return
		}
	}
}

func (u *mockWebAuthnUser) SetSessionData(data []byte) {
	u.sessionData = data
}

func (u *mockWebAuthnUser) SessionData() []byte {
	return u.sessionData
}

func (u *mockWebAuthnUser) Email() string {
	return u.email
}

func (u *mockWebAuthnUser) DisplayName() string {
	return u.displayName
}

func (u *mockWebAuthnUser) Lifecycle() qrdbsdk.Lifecycle {
	return qrdbsdk.LifecycleActive
}

func (u *mockWebAuthnUser) AuthMethods() []string {
	return nil
}

// testJWTKeyAttrs are key attributes that name sigAlg.
func testJWTKeyAttrs(sigAlg x509.SignatureAlgorithm) *types.KeyAttributes {
	return &types.KeyAttributes{SignatureAlgorithm: sigAlg}
}

// countingSigner is a handle that shows only the crypto.Signer methods of its
// key and counts the signatures.
type countingSigner struct {
	key   crypto.Signer
	calls int
}

func (c *countingSigner) Public() crypto.PublicKey { return c.key.Public() }

func (c *countingSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.calls++
	return c.key.Sign(random, digest, opts)
}

// TestDefaultJWTGenerator_SignsThroughHandle generates tokens with handles of
// software backend keys, with and without a key ID.
func TestDefaultJWTGenerator_SignsThroughHandle(t *testing.T) {
	be, err := software.NewBackend(&software.Config{
		KeyStorage: storage.New(),
		Tracker:    backend.NewMemoryAEADTracker(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, be.Close()) })

	for name, attrs := range map[string]*types.KeyAttributes{
		"RS256": {KeyAlgorithm: x509.RSA, SignatureAlgorithm: x509.SHA256WithRSA, Hash: crypto.SHA256, RSAAttributes: &types.RSAAttributes{KeySize: 2048}},
		"PS256": {KeyAlgorithm: x509.RSA, SignatureAlgorithm: x509.SHA256WithRSAPSS, Hash: crypto.SHA256, RSAAttributes: &types.RSAAttributes{KeySize: 2048}},
		"ES256": {KeyAlgorithm: x509.ECDSA, SignatureAlgorithm: x509.ECDSAWithSHA256, Hash: crypto.SHA256, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}},
		"EdDSA": {KeyAlgorithm: x509.Ed25519, SignatureAlgorithm: x509.PureEd25519},
	} {
		t.Run(name, func(t *testing.T) {
			attrs.CN = "webauthn-" + name
			attrs.KeyType = types.KeyTypeSigning
			attrs.StoreType = types.StoreSoftware
			_, err := be.GenerateKey(t.Context(), attrs)
			require.NoError(t, err)
			key, err := be.Signer(t.Context(), attrs)
			require.NoError(t, err)
			handle := &countingSigner{key: key}

			for i, keyID := range []string{"", attrs.CN} {
				gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{Signer: handle, KeyAttributes: attrs, KeyID: keyID})
				require.NoError(t, err)
				assert.Equal(t, key.Public(), gen.PublicKey())

				token, err := gen.GenerateToken(t.Context(), &mockWebAuthnUser{id: []byte("handle"), name: "handleuser"})
				require.NoError(t, err)
				assert.Equal(t, i+1, handle.calls, "one signature per token, made by the handle")

				claims, err := gen.VerifyToken(token)
				require.NoError(t, err)
				assert.Equal(t, "handleuser", claims["username"])
				kid, err := xkmsjwt.ExtractKID(token)
				require.NoError(t, err)
				assert.Equal(t, keyID, kid)
			}
		})
	}
}

// messageOnlySigner is a handle that hashes the message itself, as a phone key
// does: it refuses a digest.
type messageOnlySigner struct{ key crypto.Signer }

func (m messageOnlySigner) Public() crypto.PublicKey { return m.key.Public() }

func (m messageOnlySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("digest refused")
}

func (m messageOnlySigner) SignMessage(random io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return crypto.SignMessage(m.key, random, msg, opts)
}

// TestDefaultJWTGenerator_MessageSigner issues a token with a key that signs
// only whole messages.
func TestDefaultJWTGenerator_MessageSigner(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: messageOnlySigner{key: key}, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
	})
	require.NoError(t, err)

	token, err := gen.GenerateToken(t.Context(), &mockWebAuthnUser{id: []byte("phone"), name: "phoneuser"})
	require.NoError(t, err)
	claims, err := gen.VerifyToken(token)
	require.NoError(t, err)
	assert.Equal(t, "phoneuser", claims["username"])
}

// TestDefaultJWTGenerator_OwnsKeyAttributes changes the caller's attributes
// after construction: the next token's algorithm stays the validated one.
func TestDefaultJWTGenerator_OwnsKeyAttributes(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	attrs := &types.KeyAttributes{SignatureAlgorithm: x509.SHA256WithRSA, Hash: crypto.SHA256}
	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{Signer: key, KeyAttributes: attrs})
	require.NoError(t, err)

	attrs.SignatureAlgorithm = x509.SHA512WithRSAPSS
	attrs.Hash = crypto.SHA512

	token, err := gen.GenerateToken(t.Context(), &mockWebAuthnUser{id: []byte("owner"), name: "owner"})
	require.NoError(t, err)
	parsed, err := xkmsjwt.NewVerifier().Verify(token, key.Public())
	require.NoError(t, err)
	assert.Equal(t, "RS256", parsed.Header["alg"])
}

// rsaPublicSigner shows an RSA public key and signs nothing.
type rsaPublicSigner struct{ pub *rsa.PublicKey }

func (r rsaPublicSigner) Public() crypto.PublicKey { return r.pub }

func (r rsaPublicSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("not asked to sign")
}

// TestNewDefaultJWTGenerator_RSAKeySize pins the smallest RSA key of each RSA
// algorithm (RFC 7518 Sections 3.3 and 3.5).
func TestNewDefaultJWTGenerator_RSAKeySize(t *testing.T) {
	for _, sigAlg := range []x509.SignatureAlgorithm{
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
	} {
		t.Run(sigAlg.String(), func(t *testing.T) {
			for _, bits := range []uint{2047, 2048} {
				// Only the modulus length is read, so no small key is
				// generated: FIPS mode refuses to make one.
				n := new(big.Int).Lsh(big.NewInt(1), bits-1)
				signer := rsaPublicSigner{pub: &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}}
				gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{Signer: signer, KeyAttributes: testJWTKeyAttrs(sigAlg)})
				if bits < 2048 {
					require.ErrorIs(t, err, xkmsjwt.ErrInvalidKey)
					assert.Nil(t, gen)
					continue
				}
				require.NoError(t, err)
			}
		})
	}
}

func TestNewDefaultJWTGenerator(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name    string
		config  *JWTGeneratorConfig
		wantErr bool
		errMsg  string
	}{
		{
			name:    "nil config",
			config:  nil,
			wantErr: true,
			errMsg:  "config is required",
		},
		{
			name:    "nil signer",
			config:  &JWTGeneratorConfig{},
			wantErr: true,
			errMsg:  "signer is required",
		},
		{
			name:    "typed-nil signer",
			config:  &JWTGeneratorConfig{Signer: (*ecdsa.PrivateKey)(nil), KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256)},
			wantErr: true,
			errMsg:  "signer is required",
		},
		{
			name:    "nil Ed25519 key",
			config:  &JWTGeneratorConfig{Signer: ed25519.PrivateKey(nil), KeyAttributes: testJWTKeyAttrs(x509.PureEd25519)},
			wantErr: true,
			errMsg:  "signer is required",
		},
		{
			name:    "nil key attributes",
			config:  &JWTGeneratorConfig{Signer: privateKey},
			wantErr: true,
			errMsg:  "key attributes are nil",
		},
		{
			name:    "key attributes without a signature algorithm",
			config:  &JWTGeneratorConfig{Signer: privateKey, KeyAttributes: &types.KeyAttributes{}},
			wantErr: true,
			errMsg:  "invalid signature algorithm",
		},
		{
			name:    "algorithm of another curve",
			config:  &JWTGeneratorConfig{Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA384)},
			wantErr: true,
			errMsg:  "cannot sign ES384",
		},
		{
			name:    "algorithm of another key type",
			config:  &JWTGeneratorConfig{Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.SHA256WithRSA)},
			wantErr: true,
			errMsg:  "cannot sign RS256",
		},
		{
			name: "valid minimal config",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
			},
			wantErr: false,
		},
		{
			name: "valid full config",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				PublicKey: &privateKey.PublicKey,
				Issuer:    "test-issuer",
				Audience:  []string{"test-audience"},
				ExpiresIn: 30 * time.Minute,
				KeyID:     "test-key-id",
			},
			wantErr: false,
		},
		{
			name: "config without public key - derives from private",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				Issuer:   "custom-issuer",
				Audience: []string{"custom-audience"},
			},
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gen, err := NewDefaultJWTGenerator(tt.config)
			if tt.wantErr {
				require.Error(t, err)
				assert.Contains(t, err.Error(), tt.errMsg)
				return
			}
			require.NoError(t, err)
			require.NotNil(t, gen)
		})
	}
}

func TestDefaultJWTGenerator_GenerateToken(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name      string
		config    *JWTGeneratorConfig
		user      User
		wantErr   bool
		checkRole bool
	}{
		{
			name: "basic token generation",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
			},
			user: &mockWebAuthnUser{
				id:          []byte("user-123"),
				name:        "testuser",
				displayName: "Test User",
			},
			wantErr: false,
		},
		{
			name: "token with custom issuer and audience",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				Issuer:    "custom-issuer",
				Audience:  []string{"custom-audience"},
				ExpiresIn: 2 * time.Hour,
			},
			user: &mockWebAuthnUser{
				id:          []byte("user-456"),
				name:        "customuser",
				displayName: "Custom User",
			},
			wantErr: false,
		},
		{
			name: "token with key ID",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				KeyID: "my-key-id",
			},
			user: &mockWebAuthnUser{
				id:          []byte("user-789"),
				name:        "keyiduser",
				displayName: "KeyID User",
			},
			wantErr: false,
		},
		{
			name: "token with role",
			config: &JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
			},
			user: &mockWebAuthnUser{
				id:          []byte("admin-user"),
				name:        "adminuser",
				displayName: "Admin User",
				roleIDs:     []string{"role-id-admin", "role-id-audit"},
			},
			wantErr:   false,
			checkRole: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gen, err := NewDefaultJWTGenerator(tt.config)
			require.NoError(t, err)

			ctx := context.Background()
			token, err := gen.GenerateToken(ctx, tt.user)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.NotEmpty(t, token)

			// Verify the token
			claims, err := gen.VerifyToken(token)
			require.NoError(t, err)
			assert.NotNil(t, claims)

			// Check claims
			assert.Equal(t, tt.user.WebAuthnName(), claims["username"])
			assert.Equal(t, tt.user.WebAuthnDisplayName(), claims["name"])

			// Check role if applicable
			if tt.checkRole {
				if roleUser, ok := tt.user.(*mockWebAuthnUser); ok {
					assert.Equal(t, claimStrings(roleUser.roleIDs), claims["roles"])
					_, single := claims["role"]
					assert.False(t, single, "no single role claim is minted")
				}
			}
		})
	}
}

func TestDefaultJWTGenerator_VerifyToken(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
		Issuer:    "test-issuer",
		Audience:  []string{"test-audience"},
		ExpiresIn: time.Hour,
	})
	require.NoError(t, err)

	user := &mockWebAuthnUser{
		id:          []byte("verify-user"),
		name:        "verifyuser",
		displayName: "Verify User",
	}

	ctx := context.Background()
	token, err := gen.GenerateToken(ctx, user)
	require.NoError(t, err)

	// Verify valid token
	claims, err := gen.VerifyToken(token)
	require.NoError(t, err)
	assert.NotNil(t, claims)
	assert.Equal(t, "test-issuer", claims["iss"])
	assert.Equal(t, "verifyuser", claims["username"])
	assert.Equal(t, "Verify User", claims["name"])
}

func TestDefaultJWTGenerator_VerifyToken_InvalidToken(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
	})
	require.NoError(t, err)

	// Test with invalid token
	_, err = gen.VerifyToken("invalid-token")
	require.Error(t, err)
}

func TestDefaultJWTGenerator_VerifyToken_WrongKey(t *testing.T) {
	privateKey1, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	privateKey2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen1, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey1, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
	})
	require.NoError(t, err)

	gen2, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey2, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
	})
	require.NoError(t, err)

	user := &mockWebAuthnUser{
		id:          []byte("wrong-key-user"),
		name:        "wrongkeyuser",
		displayName: "Wrong Key User",
	}

	ctx := context.Background()
	token, err := gen1.GenerateToken(ctx, user)
	require.NoError(t, err)

	// Try to verify with different generator (different key)
	_, err = gen2.VerifyToken(token)
	require.Error(t, err)
}

func TestDefaultJWTGenerator_PublicKey(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
	})
	require.NoError(t, err)

	pubKey := gen.PublicKey()
	assert.NotNil(t, pubKey)
	assert.Equal(t, &privateKey.PublicKey, pubKey)
}

func TestDefaultJWTGenerator_Issuer(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name           string
		configIssuer   string
		expectedIssuer string
	}{
		{
			name:           "default issuer",
			configIssuer:   "",
			expectedIssuer: "go-xkms",
		},
		{
			name:           "custom issuer",
			configIssuer:   "my-custom-issuer",
			expectedIssuer: "my-custom-issuer",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				Issuer: tt.configIssuer,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.expectedIssuer, gen.Issuer())
		})
	}
}

func TestDefaultJWTGenerator_Audience(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name             string
		configAudience   []string
		expectedAudience []string
	}{
		{
			name:             "default audience",
			configAudience:   nil,
			expectedAudience: []string{"go-xkms"},
		},
		{
			name:             "empty audience slice",
			configAudience:   []string{},
			expectedAudience: []string{"go-xkms"},
		},
		{
			name:             "single custom audience",
			configAudience:   []string{"my-audience"},
			expectedAudience: []string{"my-audience"},
		},
		{
			name:             "multiple audiences",
			configAudience:   []string{"audience1", "audience2"},
			expectedAudience: []string{"audience1", "audience2"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				Audience: tt.configAudience,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.expectedAudience, gen.Audience())
		})
	}
}

func TestDefaultJWTGenerator_ExpiresIn(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name            string
		configExpiresIn time.Duration
		expectedExpiry  time.Duration
	}{
		{
			name:            "default expiry",
			configExpiresIn: 0,
			expectedExpiry:  time.Hour,
		},
		{
			name:            "custom 30 minutes",
			configExpiresIn: 30 * time.Minute,
			expectedExpiry:  30 * time.Minute,
		},
		{
			name:            "custom 2 hours",
			configExpiresIn: 2 * time.Hour,
			expectedExpiry:  2 * time.Hour,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
				ExpiresIn: tt.configExpiresIn,
			})
			require.NoError(t, err)
			assert.Equal(t, tt.expectedExpiry, gen.ExpiresIn())
		})
	}
}

func TestDefaultJWTGenerator_RoundTrip(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
		Issuer:    "round-trip-issuer",
		Audience:  []string{"round-trip-audience"},
		ExpiresIn: time.Hour,
		KeyID:     "round-trip-key",
	})
	require.NoError(t, err)

	user := &mockWebAuthnUser{
		id:          []byte("round-trip-user-id"),
		name:        "roundtripuser",
		displayName: "Round Trip User",
		roleIDs:     []string{"role-id-user"},
	}

	ctx := context.Background()

	// Generate multiple tokens and verify each
	for i := 0; i < 10; i++ {
		token, err := gen.GenerateToken(ctx, user)
		require.NoError(t, err)
		require.NotEmpty(t, token)

		claims, err := gen.VerifyToken(token)
		require.NoError(t, err)

		assert.Equal(t, "round-trip-issuer", claims["iss"])
		assert.Equal(t, "roundtripuser", claims["username"])
		assert.Equal(t, "Round Trip User", claims["name"])
		assert.Equal(t, claimStrings([]string{"role-id-user"}), claims["roles"])
	}
}

func TestDefaultJWTGenerator_WithoutPublicKey(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
		Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256),
		// No explicit PublicKey - should derive from Signer
	})
	require.NoError(t, err)

	// Public key should have been derived
	assert.NotNil(t, gen.PublicKey())

	user := &mockWebAuthnUser{
		id:          []byte("no-pub-user"),
		name:        "nopubuser",
		displayName: "No Pub User",
	}

	ctx := context.Background()
	token, err := gen.GenerateToken(ctx, user)
	require.NoError(t, err)

	// Should be able to verify
	claims, err := gen.VerifyToken(token)
	require.NoError(t, err)
	assert.Equal(t, "nopubuser", claims["username"])
}

func TestDefaultJWTGenerator_DifferentCurves(t *testing.T) {
	curves := []struct {
		name   string
		curve  elliptic.Curve
		sigAlg x509.SignatureAlgorithm
	}{
		{"P-256", elliptic.P256(), x509.ECDSAWithSHA256},
		{"P-384", elliptic.P384(), x509.ECDSAWithSHA384},
		{"P-521", elliptic.P521(), x509.ECDSAWithSHA512},
	}

	for _, tc := range curves {
		t.Run(tc.name, func(t *testing.T) {
			privateKey, err := ecdsa.GenerateKey(tc.curve, rand.Reader)
			require.NoError(t, err)

			gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{
				Signer: privateKey, KeyAttributes: testJWTKeyAttrs(tc.sigAlg),
			})
			require.NoError(t, err)

			user := &mockWebAuthnUser{
				id:          []byte("curve-user-" + tc.name),
				name:        "curveuser",
				displayName: "Curve User " + tc.name,
			}

			ctx := context.Background()
			token, err := gen.GenerateToken(ctx, user)
			require.NoError(t, err)

			claims, err := gen.VerifyToken(token)
			require.NoError(t, err)
			assert.Equal(t, "curveuser", claims["username"])
		})
	}
}

// TestDefaultJWTGenerator_EmailClaim proves the user's email login key is
// minted as its own claim so the JWT authenticator can surface it on the
// identity (go-xkms#194).
func TestDefaultJWTGenerator_EmailClaim(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256)})
	require.NoError(t, err)

	token, err := gen.GenerateToken(context.Background(), &mockWebAuthnUser{
		id:          []byte("user-email"),
		name:        "alice@example.com",
		displayName: "Alice",
		email:       "alice@example.com",
	})
	require.NoError(t, err)

	claims, err := gen.VerifyToken(token)
	require.NoError(t, err)
	assert.Equal(t, "alice@example.com", claims["email"])
}

// TestDefaultJWTGenerator_NoEmailClaimWhenEmpty proves a user with no email
// mints a token without the claim, not with an empty string.
func TestDefaultJWTGenerator_NoEmailClaimWhenEmpty(t *testing.T) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	gen, err := NewDefaultJWTGenerator(&JWTGeneratorConfig{Signer: privateKey, KeyAttributes: testJWTKeyAttrs(x509.ECDSAWithSHA256)})
	require.NoError(t, err)

	token, err := gen.GenerateToken(context.Background(), &mockWebAuthnUser{
		id:          []byte("user-noemail"),
		name:        "svc",
		displayName: "Service",
	})
	require.NoError(t, err)

	claims, err := gen.VerifyToken(token)
	require.NoError(t, err)
	_, present := claims["email"]
	assert.False(t, present, "an empty email must not be minted as a claim: %v", claims)
	assert.Equal(t, "svc", claims["username"])
}
