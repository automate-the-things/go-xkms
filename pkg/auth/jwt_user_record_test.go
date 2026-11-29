package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	qrdbauth "github.com/jeremyhahn/go-qrdb/pkg/auth"
	"github.com/jeremyhahn/go-qrdb/pkg/auth/authtest"
	"github.com/jeremyhahn/go-qrdb/pkg/auth/rbac"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"
)

var userRecordTestKey = func() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}()

func newUserRecordJWTAuthenticator(t *testing.T, users UserRecordLookup) *JWTAuthenticator {
	t.Helper()
	a, err := NewJWTAuthenticator(&JWTConfig{PublicKey: &userRecordTestKey.PublicKey, Users: users})
	require.NoError(t, err)
	return a
}

func signUserRecordTestJWT(t *testing.T, subject string, roles []string) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":       subject,
		"tenant_id": qrdbsdk.SystemTenantID,
		"exp":       time.Now().Add(5 * time.Minute).Unix(),
	}
	if roles != nil {
		claims["roles"] = roles
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(userRecordTestKey)
	require.NoError(t, err)
	return signed
}

// authorizeThroughQRDB asks the real go-qrdb RBAC authorizer, over the
// built-in system roles, whether the identity the JWT authenticator
// established may list backends.
func authorizeThroughQRDB(t *testing.T, id *Identity) error {
	t.Helper()
	authz := rbac.New(authtest.BuiltInRoles(t, qrdbsdk.SystemTenantID))
	return authz.Authorize(context.Background(), &qrdbauth.Identity{
		Subject:  id.Subject,
		TenantID: id.TenantID,
		Roles:    id.Roles,
	}, "backends", "list")
}

func TestJWTAuthenticator_RolesComeOnlyFromBoundUserRecord(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	const subject = "e2e-operator"

	t.Run("claims-only admin is denied", func(t *testing.T) {
		// The user store holds another account; subject has no record.
		other := authtest.NewFixedAuthenticator(&qrdbauth.Identity{
			Subject: "someone-else", TenantID: qrdbsdk.SystemTenantID, Roles: []string{adminRole},
		})
		a := newUserRecordJWTAuthenticator(t, UserServiceRecords(other.Users()))
		req := httptest.NewRequest("GET", "/", nil)
		req.Header.Set("Authorization", "Bearer "+signUserRecordTestJWT(t, subject, []string{adminRole}))

		id, err := a.AuthenticateHTTP(req)
		if err == nil {
			require.Error(t, authorizeThroughQRDB(t, id))
		}
	})

	t.Run("subject bound to a record holding system Admin is allowed", func(t *testing.T) {
		bound := authtest.NewFixedAuthenticator(&qrdbauth.Identity{
			Subject: subject, TenantID: qrdbsdk.SystemTenantID, Roles: []string{adminRole},
		})
		a := newUserRecordJWTAuthenticator(t, UserServiceRecords(bound.Users()))
		req := httptest.NewRequest("GET", "/", nil)
		// The token claims no role: the record alone grants Admin.
		req.Header.Set("Authorization", "Bearer "+signUserRecordTestJWT(t, subject, nil))

		id, err := a.AuthenticateHTTP(req)
		require.NoError(t, err)
		require.NoError(t, authorizeThroughQRDB(t, id))
	})
}

func TestBindUserRecords_StaticTokenRolesComeOnlyFromRecord(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	owner := Identity{Subject: "desktop-owner", TenantID: qrdbsdk.SystemTenantID, Roles: []string{adminRole}}
	static := NewStaticTokenAuthenticator("per-launch", owner)

	t.Run("no record holds no role and is denied", func(t *testing.T) {
		other := authtest.NewFixedAuthenticator(&qrdbauth.Identity{Subject: "someone-else", TenantID: qrdbsdk.SystemTenantID})
		a := BindUserRecords(static, func() UserRecordLookup { return UserServiceRecords(other.Users()) })
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("Authorization", "Bearer per-launch")
		id, err := a.AuthenticateHTTP(r)
		require.NoError(t, err)
		require.Empty(t, id.Roles)
		require.Error(t, authorizeThroughQRDB(t, id))
	})

	t.Run("record holding system Admin is allowed", func(t *testing.T) {
		bound := authtest.NewFixedAuthenticator(&qrdbauth.Identity{Subject: "desktop-owner", TenantID: qrdbsdk.SystemTenantID, Roles: []string{adminRole}})
		a := BindUserRecords(static, func() UserRecordLookup { return UserServiceRecords(bound.Users()) })
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("Authorization", "Bearer per-launch")
		id, err := a.AuthenticateHTTP(r)
		require.NoError(t, err)
		require.NoError(t, authorizeThroughQRDB(t, id))
	})
}
