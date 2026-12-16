package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// signExternalRolesToken signs a token that carries both role claims.
func signExternalRolesToken(t *testing.T, key *ecdsa.PrivateKey) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":       "user-123",
		"iss":       "https://idp.example.com",
		"aud":       "xkms",
		"exp":       time.Now().Add(time.Hour).Unix(),
		"iat":       time.Now().Unix(),
		"roles":     []string{"admin"},
		"role":      "admin",
		"username":  "alice",
		"tenant_id": "tenant-1",
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key)
	require.NoError(t, err)
	return signed
}

func authenticateBearer(t *testing.T, a *JWTAuthenticator, tok string) *Identity {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	identity, err := a.AuthenticateHTTP(req)
	require.NoError(t, err)
	require.NotNil(t, identity)
	return identity
}

func TestJWTAuthenticator_ExternalIssuerGrantsNoClaimRoles(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tok := signExternalRolesToken(t, key)

	cases := []struct {
		name      string
		external  bool
		wantRoles []string
	}{
		{name: "external issuer", external: true, wantRoles: nil},
		{name: "own issuer", external: false, wantRoles: []string{"admin"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a, err := NewJWTAuthenticator(&JWTConfig{
				PublicKey:      &key.PublicKey,
				Issuer:         "https://idp.example.com",
				Audience:       []string{"xkms"},
				ExternalIssuer: tc.external,
			})
			require.NoError(t, err)

			identity := authenticateBearer(t, a, tok)
			assert.Equal(t, "user-123", identity.Subject)
			assert.Equal(t, "alice", identity.Metadata["username"])
			assert.Equal(t, "tenant-1", identity.TenantID)
			if tc.wantRoles == nil {
				assert.Empty(t, identity.Roles)
			} else {
				assert.Equal(t, tc.wantRoles, identity.Roles)
			}
		})
	}
}
