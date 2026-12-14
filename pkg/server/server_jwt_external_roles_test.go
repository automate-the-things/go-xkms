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
	qrdbuser "github.com/jeremyhahn/go-qrdb/pkg/user"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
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

	// The node's system Admin account exists; an external token naming it,
	// by its subject or by a username claim, never takes on its roles.
	rec, err := server.UserRecords().LookupUserRecord(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID), qrdbsdk.SystemTenantID, "admin")
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.NotEmpty(t, rec.RoleIDs)
	for _, claims := range []jwt.MapClaims{
		{"sub": "eve", "username": "admin", "tenant_id": qrdbsdk.SystemTenantID},
		{"sub": "admin", "username": "admin", "tenant_id": qrdbsdk.SystemTenantID, "sub_kind": "username"},
	} {
		claims["iss"] = "https://idp.example.com"
		claims["aud"] = "xkms"
		claims["exp"] = time.Now().Add(time.Hour).Unix()
		tok, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(key)
		require.NoError(t, err)
		identity := bearerIdentity(t, jwtAuth, tok)
		assert.Empty(t, identity.Roles, "claims %v", claims)
	}
}

// TestServer_EnsureUserRecord_CreatesAndReconciles checks that EnsureUserRecord
// creates a missing record, and puts an existing record's roles and
// lifecycle back to the ones asked for.
func TestServer_EnsureUserRecord_CreatesAndReconciles(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, err := newServerWithCleanup(t, createMinimalConfig(t))
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()
	require.NotNil(t, server.qrdbNode)
	users := server.qrdbNode.UserService()
	require.NotNil(t, users)

	tenant := qrdbsdk.SystemTenantID
	ctx := qrdbsdk.ContextWithTenant(context.Background(), tenant)
	adminRole := qrdbsdk.SystemRoleID(tenant, qrdbsdk.RoleNameAdmin)
	require.NoError(t, server.EnsureUserRecord(ctx, tenant, "ensure-owner", []string{adminRole}))
	rec, err := users.GetUserByUsername(ctx, tenant, "ensure-owner")
	require.NoError(t, err)
	assert.Equal(t, []string{adminRole}, rec.RoleIDs)
	assert.Equal(t, qrdbuser.LifecycleActive, rec.Lifecycle)

	_, err = users.UpdateUser(ctx, &qrdbuser.UpdateUserRequest{ID: rec.ID, RoleIDs: []string{}})
	require.NoError(t, err)
	require.NoError(t, users.DisableUser(ctx, rec.ID))

	require.NoError(t, server.EnsureUserRecord(ctx, tenant, "ensure-owner", []string{adminRole}))
	again, err := users.GetUserByUsername(ctx, tenant, "ensure-owner")
	require.NoError(t, err)
	assert.Equal(t, rec.ID, again.ID)
	assert.Equal(t, []string{adminRole}, again.RoleIDs)
	assert.Equal(t, qrdbuser.LifecycleActive, again.Lifecycle)
}

// TestServer_CreateJWTAuthenticator_OwnIssuerRolesComeFromUserRecord checks
// that a token minted by the server's own issuer takes its roles from the
// subject's go-qrdb user record, never from its roles claim.
func TestServer_CreateJWTAuthenticator_OwnIssuerRolesComeFromUserRecord(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	server, err := newServerWithCleanup(t, createMinimalConfig(t))
	require.NoError(t, err)
	defer func() { _ = server.Shutdown() }()

	server.config.Auth.JWT = nil
	server.tokenIssuer = newTestTokenIssuer(t)

	jwtAuth, err := server.createJWTAuthenticator()
	require.NoError(t, err)

	users := server.UserRecords()
	require.NotNil(t, users)
	tenant := qrdbsdk.SystemTenantID
	rec, err := users.LookupUserRecord(qrdbsdk.ContextWithTenant(context.Background(), tenant), tenant, "admin")
	require.NoError(t, err)
	require.NotNil(t, rec)
	require.NotEmpty(t, rec.RoleIDs)

	t.Run("subject with a record gets the record's roles", func(t *testing.T) {
		pair, err := server.tokenIssuer.Mint(context.Background(), &auth.Identity{
			Subject: "admin",
			Roles:   []string{"role-from-claim"},
		})
		require.NoError(t, err)

		identity := bearerIdentity(t, jwtAuth, pair.AccessToken)
		assert.Equal(t, "admin", identity.Subject)
		assert.ElementsMatch(t, rec.RoleIDs, identity.Roles)
	})

	t.Run("subject without a record gets no claim roles", func(t *testing.T) {
		pair, err := server.tokenIssuer.Mint(context.Background(), &auth.Identity{
			Subject: "local-user",
			Roles:   []string{"role-admin"},
		})
		require.NoError(t, err)

		identity := bearerIdentity(t, jwtAuth, pair.AccessToken)
		assert.Equal(t, "local-user", identity.Subject)
		assert.Empty(t, identity.Roles)
	})
}
