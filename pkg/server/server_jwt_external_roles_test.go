package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

func bearerIdentity(t *testing.T, a *auth.JWTAuthenticator, tok string) *auth.Identity {
	t.Helper()
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	identity, err := a.AuthenticateHTTP(req)
	require.NoError(t, err)
	require.NotNil(t, identity)
	return identity
}

// TestServer_CreateJWTAuthenticator_ExternalKeyDropsClaimRoles checks that a
// token verified with an operator-supplied key grants no roles from claims.
func TestServer_CreateJWTAuthenticator_ExternalKeyDropsClaimRoles(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	keyFile := filepath.Join(t.TempDir(), "idp-public.pem")
	require.NoError(t, os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600))

	cfg := createMinimalConfig(t)
	cfg.Auth.JWT = &config.JWTConfig{
		PublicKeyFile: keyFile,
		Issuer:        "https://idp.example.com",
		Audience:      []string{"xkms"},
	}
	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	jwtAuth, err := server.createJWTAuthenticator()
	require.NoError(t, err)

	tok, err := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
		"sub":   "idp-user",
		"iss":   "https://idp.example.com",
		"aud":   "xkms",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"roles": []string{"admin"},
		"role":  "admin",
	}).SignedString(key)
	require.NoError(t, err)

	identity := bearerIdentity(t, jwtAuth, tok)
	assert.Equal(t, "idp-user", identity.Subject)
	assert.Empty(t, identity.Roles)
}

// TestServer_CreateJWTAuthenticator_OwnIssuerKeepsRoles checks that a token
// minted by the server's own issuer keeps its roles claim.
func TestServer_CreateJWTAuthenticator_OwnIssuerKeepsRoles(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, err := newServerWithCleanup(t, createMinimalConfig(t))
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	server.config.Auth.JWT = nil
	server.tokenIssuer = newTestTokenIssuer(t)

	jwtAuth, err := server.createJWTAuthenticator()
	require.NoError(t, err)

	pair, err := server.tokenIssuer.Mint(context.Background(), &auth.Identity{
		Subject: "local-user",
		Roles:   []string{"role-admin"},
	})
	require.NoError(t, err)

	identity := bearerIdentity(t, jwtAuth, pair.AccessToken)
	assert.Equal(t, "local-user", identity.Subject)
	assert.Equal(t, []string{"role-admin"}, identity.Roles)
}
