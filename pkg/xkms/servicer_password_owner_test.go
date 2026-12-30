package xkms_test

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// These tests decide the shared-password override through the REAL
// authorizer of a first-boot node, with xkms's permissions registered, so
// go-qrdb itself resolves passwords:administer_shared: its self scope, its
// Admin and SO grants, and Owner holding every registered permission. They
// live in the external test package because pkg/apimodule, which registers
// the permissions, imports pkg/xkms.

const ownerTestTenant = "tenant-1"

// sharedOverrideNode is a first-boot node with ownerTestTenant provisioned,
// wired as the service's authorizer.
type sharedOverrideNode struct {
	node  *testutil.FirstBootNode
	authz *auth.Authorizer
	check func(context.Context, *staticpw.StaticPassword) error
}

func newSharedOverrideNode(t *testing.T) *sharedOverrideNode {
	t.Helper()
	apimodule.RegisterRoleGrants()
	svc, check := xkms.NewSharedPasswordServiceForTest(t)
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant(ownerTestTenant))
	svc.SetUserClients(n.Client().Users(), n.Client().Roles())
	authz := auth.NewAuthorizer(n.Client().RBAC())
	svc.SetAuthorizer(authz)
	return &sharedOverrideNode{node: n, authz: authz, check: check}
}

func (s *sharedOverrideNode) roleID(t *testing.T, tenantID, roleName string) string {
	t.Helper()
	id, err := s.node.RoleID(tenantID, roleName)
	require.NoError(t, err)
	return id
}

// bobChecks runs the override check for bob, in ownerTestTenant holding
// roles, against alice's shared entry.
func (s *sharedOverrideNode) bobChecks(roles ...string) error {
	return s.check(bobCtx(ownerTestTenant, roles...), alicesEntry())
}

func bobCtx(tenantID string, roles ...string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject:  "bob",
		TenantID: tenantID,
		Roles:    roles,
	})
}

func alicesEntry() *staticpw.StaticPassword {
	return &staticpw.StaticPassword{OwnerID: "alice", Shared: true}
}

// ownerRoleID is the tenant's Owner role id. A provisioned tenant seeds no
// Owner role, so the id is go-qrdb's deterministic system role id.
// TestCheckSharedPasswordOwnership_SystemTenantAdminRefusedInTenant: the
// system tenant's Admin role id confers nothing in another tenant, because
// the override is self-scoped and the service binds the caller's own tenant.
func TestCheckSharedPasswordOwnership_SystemTenantAdminRefusedInTenant(t *testing.T) {
	s := newSharedOverrideNode(t)
	err := s.bobChecks(s.roleID(t, qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin))
	assert.ErrorIs(t, err, staticpw.ErrNotOwner)
}

// TestCheckSharedPasswordOwnership_TenantAdminAllowed is the positive control
// through the same authorizer: the tenant's own Admin and SO hold the
// override.
func TestCheckSharedPasswordOwnership_TenantAdminAllowed(t *testing.T) {
	s := newSharedOverrideNode(t)
	for _, role := range []string{qrdbsdk.RoleNameAdmin, qrdbsdk.RoleNameSO} {
		assert.NoError(t, s.bobChecks(s.roleID(t, ownerTestTenant, role)), role)
	}
}

// TestCheckSharedPasswordOwnership_OwnerRefused: go-qrdb grants Owner every
// registered permission, passwords:administer_shared included, but the
// override stays with Admin and SO, so an Owner-only caller is refused. A
// provisioned tenant seeds no Owner role, so the Owner first boot seeds in
// the system tenant is the one that holds the permission.
func TestCheckSharedPasswordOwnership_OwnerRefused(t *testing.T) {
	// In FIPS mode go-qrdb separates duties and the Owner role grants nothing.
	if !fipstest.OutsideFIPS(t) {
		return
	}
	s := newSharedOverrideNode(t)
	ctx := bobCtx(qrdbsdk.SystemTenantID, s.roleID(t, qrdbsdk.SystemTenantID, qrdbsdk.RoleNameOwner))
	require.NoError(t, s.authz.Authorize(ctx, auth.GetIdentity(ctx),
		qrdbsdk.PermissionResource(xkms.PermissionPasswordsAdministerShared), qrdbsdk.PermissionAction(xkms.PermissionPasswordsAdministerShared)),
		"the authorizer must grant Owner the override for this test to prove the service refusal")
	err := s.check(ctx, alicesEntry())
	assert.ErrorIs(t, err, staticpw.ErrNotOwner)
	assert.ErrorIs(t, err, xkms.ErrOwnerSharedOverride)
}

// TestPermissionPasswordsAdministerShared_IsTheXKMSOwnedWholePermission pins
// passwords:administer_shared as a whole permission pkg/xkms declares:
// go-qrdb's registry has no such name, so xkms owns it and pkg/auth declares
// no passwords resource or administer_shared action for it.
func TestPermissionPasswordsAdministerShared_IsTheXKMSOwnedWholePermission(t *testing.T) {
	assert.Equal(t, qrdbsdk.Permission("passwords:administer_shared"), xkms.PermissionPasswordsAdministerShared)
	for _, p := range []qrdbsdk.Permission{
		qrdbsdk.PermissionPasswordsRead, qrdbsdk.PermissionPasswordsWrite, qrdbsdk.PermissionPasswordsDelete,
		qrdbsdk.PermissionPasswordsGenerate, qrdbsdk.PermissionPasswordsLock, qrdbsdk.PermissionPasswordsUnlock,
	} {
		assert.NotEqual(t, p, xkms.PermissionPasswordsAdministerShared, "passwords:administer_shared must not shadow a go-qrdb permission")
	}
}

// TestCheckSharedPasswordOwnership_OwnerAndAdminAllowed: holding Owner does
// not take the override from a caller who also holds its tenant's Admin.
func TestCheckSharedPasswordOwnership_OwnerAndAdminAllowed(t *testing.T) {
	s := newSharedOverrideNode(t)
	ctx := bobCtx(qrdbsdk.SystemTenantID,
		s.roleID(t, qrdbsdk.SystemTenantID, qrdbsdk.RoleNameOwner),
		s.roleID(t, qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin),
	)
	assert.NoError(t, s.check(ctx, alicesEntry()))
}
