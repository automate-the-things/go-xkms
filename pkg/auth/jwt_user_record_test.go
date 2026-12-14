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
	authz := qrdbsdk.NewRBACAuthorizer(newBuiltInRoleStore(qrdbsdk.SystemTenantID))
	return authz.Authorize(context.Background(), &qrdbsdk.Identity{
		Subject:  id.Subject,
		TenantID: id.TenantID,
		Roles:    id.Roles,
	}, "backends", "list")
}

// fixedQRDBAuthenticator authenticates every request as one identity.
type fixedQRDBAuthenticator struct {
	id *qrdbsdk.Identity
}

func newFixedQRDBAuthenticator(id *qrdbsdk.Identity) *fixedQRDBAuthenticator {
	return &fixedQRDBAuthenticator{id: id}
}

func (a *fixedQRDBAuthenticator) Authenticate(context.Context) (*qrdbsdk.Identity, error) {
	cp := *a.id
	return &cp, nil
}

func (a *fixedQRDBAuthenticator) Name() string { return "fixed" }

// Users returns a read-only store holding only the identity's own active account.
func (a *fixedQRDBAuthenticator) Users() qrdbsdk.UserServicer {
	return fixedQRDBUsers{id: a.id}
}

type fixedQRDBUsers struct {
	qrdbsdk.UserServicer
	id *qrdbsdk.Identity
}

func (u fixedQRDBUsers) GetUserByUsername(_ context.Context, tenantID, username string) (*qrdbsdk.User, error) {
	if tenantID != u.id.TenantID || username != u.id.Subject {
		return nil, &qrdbsdk.UserNotFoundError{}
	}
	return &qrdbsdk.User{
		ID:         1,
		Username:   u.id.Subject,
		TenantID:   u.id.TenantID,
		RoleIDs:    append([]string(nil), u.id.Roles...),
		Attributes: u.id.Attributes,
		Lifecycle:  qrdbsdk.LifecycleActive,
	}, nil
}

// builtInRoleStore is a read-only role store holding one tenant's built-in roles.
type builtInRoleStore struct {
	qrdbsdk.RoleServicer
	roles []*qrdbsdk.Role
}

func newBuiltInRoleStore(tenantID string) *builtInRoleStore {
	return &builtInRoleStore{roles: qrdbsdk.BuiltInRoles(tenantID)}
}

func (s *builtInRoleStore) find(match func(*qrdbsdk.Role) bool) (*qrdbsdk.Role, bool) {
	for _, r := range s.roles {
		if match(r) {
			return r, true
		}
	}
	return nil, false
}

func (s *builtInRoleStore) GetRole(_ context.Context, id string) (*qrdbsdk.Role, error) {
	if r, ok := s.find(func(r *qrdbsdk.Role) bool { return r.ID == id || r.Name == id }); ok {
		return r, nil
	}
	return nil, &qrdbsdk.RoleNotFoundError{ID: id}
}

func (s *builtInRoleStore) GetRoleByName(_ context.Context, tenantID, name string) (*qrdbsdk.Role, error) {
	if r, ok := s.find(func(r *qrdbsdk.Role) bool { return r.TenantID == tenantID && r.Name == name }); ok {
		return r, nil
	}
	return nil, &qrdbsdk.RoleNotFoundError{ID: name}
}

func (s *builtInRoleStore) ResolvePermissions(_ context.Context, roleIDs []string) ([]qrdbsdk.Permission, error) {
	var perms []qrdbsdk.Permission
	for _, id := range roleIDs {
		if r, ok := s.find(func(r *qrdbsdk.Role) bool { return r.ID == id || r.Name == id }); ok && !r.Deleting {
			perms = append(perms, r.Permissions...)
		}
	}
	return perms, nil
}

func TestJWTAuthenticator_RolesComeOnlyFromBoundUserRecord(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	const subject = "e2e-operator"

	t.Run("claims-only admin is denied", func(t *testing.T) {
		// The user store holds another account; subject has no record.
		other := newFixedQRDBAuthenticator(&qrdbsdk.Identity{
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
		bound := newFixedQRDBAuthenticator(&qrdbsdk.Identity{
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

func signSubjectKindTestJWT(t *testing.T, subject, username, kind string) string {
	t.Helper()
	claims := jwt.MapClaims{
		"sub":                  subject,
		"username":             username,
		"tenant_id":            qrdbsdk.SystemTenantID,
		"exp":                  time.Now().Add(5 * time.Minute).Unix(),
		SubjectKindMetadataKey: kind,
	}
	signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(userRecordTestKey)
	require.NoError(t, err)
	return signed
}

func TestJWTAuthenticator_UserHandleTokenNotBoundToReusedUsername(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	// The username "alice" now belongs to account 2; the token was minted for deleted account 1.
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 2, Username: "alice", TenantID: qrdbsdk.SystemTenantID,
		RoleIDs: []string{adminRole}, Lifecycle: qrdbsdk.LifecycleActive,
	}})
	a := newUserRecordJWTAuthenticator(t, users)

	stale := httptest.NewRequest("GET", "/", nil)
	stale.Header.Set("Authorization", "Bearer "+signSubjectKindTestJWT(t, userHandleSubject(1), "alice", SubjectKindUserHandle))
	id, err := a.AuthenticateHTTP(stale)
	require.Error(t, err)
	require.Nil(t, id)

	current := httptest.NewRequest("GET", "/", nil)
	current.Header.Set("Authorization", "Bearer "+signSubjectKindTestJWT(t, userHandleSubject(2), "alice", SubjectKindUserHandle))
	id, err = a.AuthenticateHTTP(current)
	require.NoError(t, err)
	require.Equal(t, SubjectKindUserHandle, id.Metadata[SubjectKindMetadataKey])
	require.Equal(t, []string{adminRole}, id.Roles)
}


// TestJWTAuthenticator_UsernameClaimNotTheSubjectRefused checks that a token
// whose username claim names another account than its subject is refused,
// with or without a subject kind, and never gets that account's roles.
func TestJWTAuthenticator_UsernameClaimNotTheSubjectRefused(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 1, Username: "admin", TenantID: qrdbsdk.SystemTenantID,
		RoleIDs: []string{adminRole}, Lifecycle: qrdbsdk.LifecycleActive,
	}})
	a := newUserRecordJWTAuthenticator(t, users)

	for _, kind := range []string{"", SubjectKindUsername} {
		claims := jwt.MapClaims{
			"sub":       "eve",
			"username":  "admin",
			"tenant_id": qrdbsdk.SystemTenantID,
			"exp":       time.Now().Add(5 * time.Minute).Unix(),
		}
		if kind != "" {
			claims[SubjectKindMetadataKey] = kind
		}
		signed, err := jwt.NewWithClaims(jwt.SigningMethodES256, claims).SignedString(userRecordTestKey)
		require.NoError(t, err)
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+signed)
		id, err := a.AuthenticateHTTP(r)
		require.Error(t, err, "kind %q", kind)
		require.Nil(t, id, "kind %q", kind)
	}
}

// TestJWTAuthenticator_ExternalIssuerNeverBoundToLocalAccount checks that an
// external issuer's token gets no roles, neither from its claims nor from
// the local account its subject or username claim names.
func TestJWTAuthenticator_ExternalIssuerNeverBoundToLocalAccount(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 1, Username: "admin", TenantID: qrdbsdk.SystemTenantID,
		RoleIDs: []string{adminRole}, Lifecycle: qrdbsdk.LifecycleActive,
	}})
	a, err := NewJWTAuthenticator(&JWTConfig{PublicKey: &userRecordTestKey.PublicKey, Users: users, ExternalIssuer: true})
	require.NoError(t, err)

	for _, tok := range []string{
		signSubjectKindTestJWT(t, "eve", "admin", SubjectKindUsername),
		signSubjectKindTestJWT(t, "admin", "admin", SubjectKindUsername),
		signUserRecordTestJWT(t, "admin", []string{adminRole}),
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set("Authorization", "Bearer "+tok)
		id, err := a.AuthenticateHTTP(r)
		require.NoError(t, err)
		require.Empty(t, id.Roles)
	}
}

// TestJWTAuthenticator_UserLookupRunsOnTheRequestContext checks that the
// user-record lookup runs on the request's context: a request whose context
// has ended is not authenticated.
func TestJWTAuthenticator_UserLookupRunsOnTheRequestContext(t *testing.T) {
	a := newUserRecordJWTAuthenticator(t, stalledRecords{hadDeadline: make(chan bool, 1)})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequest("GET", "/", nil).WithContext(ctx)
	r.Header.Set("Authorization", "Bearer "+signUserRecordTestJWT(t, "bob", nil))
	id, err := a.AuthenticateHTTP(r)
	require.ErrorIs(t, err, context.Canceled)
	require.Nil(t, id)
}

func TestJWTAuthenticator_UnknownSubjectKindRefused(t *testing.T) {
	users := UserServiceRecords(tenantCheckedUsers{user: &qrdbsdk.User{
		ID: 2, Username: "alice", TenantID: qrdbsdk.SystemTenantID, Lifecycle: qrdbsdk.LifecycleActive,
	}})
	a := newUserRecordJWTAuthenticator(t, users)
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+signSubjectKindTestJWT(t, "alice", "alice", "bogus"))
	_, err := a.AuthenticateHTTP(req)
	require.Error(t, err)
}

// TestJWTAuthenticator_NoUserLookupKeepsSignedRolesClaim proves an
// authenticator with no user-record lookup (no go-qrdb user plane to bind
// to) keeps the roles the issuer signed into the token, while one with a
// lookup still takes them only from the bound record.
func TestJWTAuthenticator_NoUserLookupKeepsSignedRolesClaim(t *testing.T) {
	want := []string{"role-id-a", "role-id-b"}

	a := newUserRecordJWTAuthenticator(t, nil)
	req := httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+signUserRecordTestJWT(t, "dana", want))
	id, err := a.AuthenticateHTTP(req)
	require.NoError(t, err)
	require.Equal(t, want, id.Roles)

	bound := newUserRecordJWTAuthenticator(t, UserServiceRecords(newFixedQRDBAuthenticator(&qrdbsdk.Identity{
		Subject: "dana", TenantID: qrdbsdk.SystemTenantID,
	}).Users()))
	req = httptest.NewRequest("GET", "/", nil)
	req.Header.Set("Authorization", "Bearer "+signUserRecordTestJWT(t, "dana", want))
	id, err = bound.AuthenticateHTTP(req)
	require.NoError(t, err)
	require.Empty(t, id.Roles, "a bound record holding no role grants none, whatever the token claims")
}

// bindingResolver resolves a static-token identity to its binding unchanged,
// so the roles under test come only from the record BindUserRecords reads.
type bindingResolver struct{}

// ResolveUser returns a copy of id.
func (bindingResolver) ResolveUser(_ context.Context, id *Identity) (*Identity, error) {
	cp := *id
	return &cp, nil
}

func TestBindUserRecords_StaticTokenRolesComeOnlyFromRecord(t *testing.T) {
	adminRole := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)
	owner := Identity{Subject: "desktop-owner", TenantID: qrdbsdk.SystemTenantID, Roles: []string{adminRole}}
	static := NewStaticTokenAuthenticator("per-launch", owner, bindingResolver{})

	t.Run("no record holds no role and is denied", func(t *testing.T) {
		other := newFixedQRDBAuthenticator(&qrdbsdk.Identity{Subject: "someone-else", TenantID: qrdbsdk.SystemTenantID})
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
		bound := newFixedQRDBAuthenticator(&qrdbsdk.Identity{Subject: "desktop-owner", TenantID: qrdbsdk.SystemTenantID, Roles: []string{adminRole}})
		a := BindUserRecords(static, func() UserRecordLookup { return UserServiceRecords(bound.Users()) })
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "127.0.0.1:50000"
		r.Header.Set("Authorization", "Bearer per-launch")
		id, err := a.AuthenticateHTTP(r)
		require.NoError(t, err)
		require.NoError(t, authorizeThroughQRDB(t, id))
	})
}
