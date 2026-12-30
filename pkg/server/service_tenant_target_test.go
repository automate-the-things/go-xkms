package server

import (
	"context"
	"errors"
	"net/http"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// recordingTargetAuthorizer records the target-tenant decision it is asked
// for and admits it.
type recordingTargetAuthorizer struct {
	calls  int
	tenant string
	perm   qrdbsdk.Permission
}

func (r *recordingTargetAuthorizer) AuthorizeTenantTarget(_ context.Context, tenantID string, perm qrdbsdk.Permission) error {
	r.calls++
	r.tenant, r.perm = tenantID, perm
	return nil
}

// daemonTargetFixture composes a service the way xkmsd does: the xkms
// module is bound to the host's REST server (WithRESTServer), so it never
// composes the service itself, and the host hands its target-aware
// authorizer to the module. RBAC is disabled (no rbacAuthorizer); the users
// client is a real go-qrdb node's with a provisioned second tenant.
func daemonTargetFixture(t *testing.T, target *recordingTargetAuthorizer) (*xkms.XKMSService, *testutil.FirstBootNode) {
	t.Helper()
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant("tenant-b"))

	svc := &xkms.XKMSService{}
	svc.SetUserClients(n.Client().Users(), n.Client().Roles())
	module, err := apimodule.NewModule(
		func() *xkms.XKMSService { return svc },
		apimodule.WithRESTServer(func() *rest.Server { return nil }),
	)
	require.NoError(t, err)
	if target != nil {
		module.SetTenantTargetAuthorizer(target)
	}
	s := &Server{xkmsModule: module}
	s.wireServiceAuthorization(svc)
	return svc, n
}

func systemAdminCtx(t *testing.T, n *testutil.FirstBootNode) context.Context {
	t.Helper()
	role, err := n.RoleID(qrdbsdk.SystemTenantID, "admin")
	require.NoError(t, err)
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin", TenantID: qrdbsdk.SystemTenantID, Roles: []string{role},
	})
}

// TestWireServiceAuthorization_DaemonForeignCreateAskedOfHostTarget: SPEC
// row authz-tenant-iam on the daemon's composition. With RBAC disabled, a
// system administrator's create in another tenant is put to the host's
// target authorizer for users:create on the named tenant, and go-qrdb's
// users client refuses it after the target admits it: tenant-b holds no
// such user.
func TestWireServiceAuthorization_DaemonForeignCreateAskedOfHostTarget(t *testing.T) {
	target := &recordingTargetAuthorizer{}
	svc, n := daemonTargetFixture(t, target)
	ctx := systemAdminCtx(t, n)

	_, err := svc.CreateUser(ctx, &transport.CreateUserRequest{
		Username: "device-b", WithoutEmailLoginKey: true, TenantID: "tenant-b",
	})
	require.Error(t, err, "go-qrdb must refuse a system administrator a user in another tenant")
	assert.Equal(t, 1, target.calls, "the host's target authorizer must decide the foreign create")
	assert.Equal(t, "tenant-b", target.tenant)
	assert.Equal(t, qrdbsdk.PermissionUsersCreate, target.perm)
	var local *qrdbsdk.PermissionDeniedError
	assert.False(t, errors.As(err, &local), "the refusal must be go-qrdb's, not the missing-target denial: %v", err)

	role, err := n.RoleID("tenant-b", "admin")
	require.NoError(t, err)
	bctx := qrdbsdk.ContextWithTenant(auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "admin@tenant-b", TenantID: "tenant-b", Roles: []string{role},
	}), "tenant-b")
	listed, err := n.Client().Users().ListUsers(bctx, &qrdbtransport.ListUsersRequest{TenantID: "tenant-b"})
	require.NoError(t, err)
	for _, u := range listed.Users {
		assert.NotEqual(t, "device-b", u.Username, "tenant-b must hold no user the system administrator was refused")
	}
}

// TestNewServer_ServiceDecidesForeignTenantOnHostTarget: xkmsd's production
// constructor leaves the composed service with the target-aware authorizer
// the unified server handed the xkms module. A system administrator's create
// in a provisioned second tenant is therefore decided on that tenant and
// refused by go-qrdb's self-scope rule, never by the service's own refusal
// for a missing target authorizer, which is what a dropped one would answer.
func TestNewServer_ServiceDecidesForeignTenantOnHostTarget(t *testing.T) {
	node := startHSMDeviceNode(t, func(cfg *config.Config) {
		cfg.Barrier = config.BarrierConfig{Enabled: true, Strategy: "none"}
	})
	status, body, err := node.call(&node.peer, http.MethodPost, "/api/v1/tenants/",
		map[string]any{"id": "tenant-b", "name": "Tenant B",
			"admin_username": testutil.FirstBootTenantAdmin, "admin_key_fingerprint": testutil.FirstAdminKeyFingerprint()})
	require.NoError(t, err)
	require.Equalf(t, http.StatusCreated, status, "create the second tenant: %s", body)

	svc, err := xkms.Get()
	require.NoError(t, err)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{
		Subject:  "admin",
		TenantID: qrdbsdk.SystemTenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	})
	_, err = svc.CreateUser(ctx, &transport.CreateUserRequest{
		Username: "device-b", WithoutEmailLoginKey: true, TenantID: "tenant-b",
	})
	var denied *qrdbsdk.PermissionDeniedError
	require.ErrorAs(t, err, &denied)
	assert.Contains(t, denied.Reason, "self-scope permission",
		"the refusal must be go-qrdb's scope rule on tenant-b, not the service's missing-target denial")
}

// TestWireServiceAuthorization_NoHostTargetRefusesForeignCreate: a host that
// hands the module no target authorizer leaves a foreign-tenant create
// without a decision to obtain, so the service refuses it before go-qrdb,
// while the administrator's own tenant stays open with RBAC disabled.
func TestWireServiceAuthorization_NoHostTargetRefusesForeignCreate(t *testing.T) {
	svc, n := daemonTargetFixture(t, nil)
	ctx := systemAdminCtx(t, n)

	_, err := svc.CreateUser(ctx, &transport.CreateUserRequest{
		Username: "device-b", WithoutEmailLoginKey: true, TenantID: "tenant-b",
	})
	var denied *qrdbsdk.PermissionDeniedError
	assert.True(t, errors.As(err, &denied), "want the missing-target denial, got %v", err)

	_, err = svc.CreateUser(ctx, &transport.CreateUserRequest{
		Username: "device-a", WithoutEmailLoginKey: true, TenantID: qrdbsdk.SystemTenantID,
	})
	require.NoError(t, err, "the administrator's own tenant stays open with RBAC disabled")
}
