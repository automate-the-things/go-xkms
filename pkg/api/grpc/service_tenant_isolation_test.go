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

package grpc

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// newTenantServiceWiredXKMS builds an XKMSService backed by go-qrdb's
// TenantService composed over an unsealed in-memory barrier, so the gRPC tenant
// handlers exercise the servicer-routed (isolation-aware) path rather than the
// legacy barrier-registry fallback.
func newTenantServiceWiredXKMS(t *testing.T) *xkms.XKMSService {
	t.Helper()
	svc, _ := newTenantServiceWiredXKMSAdmins(t)
	return svc
}

// newTenantServiceWiredXKMSAdmins is newTenantServiceWiredXKMS that also
// returns the user service the new tenants' first admins are created in.
func newTenantServiceWiredXKMSAdmins(t *testing.T) (*xkms.XKMSService, *testutil.FirstAdminUsers) {
	t.Helper()
	ctx := systemCallerCtx()

	base := storage.NewMemory()
	barrier, err := seal.NewBarrier(discardLogger(), base, seal.BarrierConfig{
		RootKeyPath:     "core/seal",
		PreferenceOrder: []seal.StrategyID{seal.StrategyPassphrase},
	}, seal.NewSoftwareStrategy())
	require.NoError(t, err)

	creds := seal.MustCredentials(t.Context(), []byte("test-password"))
	defer creds.Secret.Destroy()
	require.NoError(t, barrier.Initialize(ctx, creds))
	if barrier.IsSealed() {
		require.NoError(t, barrier.Unseal(ctx, creds))
	}

	registry, err := seal.NewBarrierRegistry(barrier)
	require.NoError(t, err)

	tenantSvc, err := seal.NewHardwareTenantService(barrier, registry, discardLogger(), nil)
	require.NoError(t, err)

	setupXKMSForTest(t)
	svc, err := xkms.Get()
	require.NoError(t, err)
	svc.SetTenantService(tenantSvc)
	admins := testutil.NewFirstAdminUsers()
	svc.SetFirstAdminUsers(func() xkms.FirstAdminUserService { return admins })
	t.Cleanup(func() { xkms.Reset() })
	return svc, admins
}

// TestCreateTenant_ServicerRoutedIsolation verifies that a CreateTenant gRPC
// call routes through the XKMSService servicer (go-qrdb TenantService) and that
// the requested isolation mode round-trips on the response.
func TestCreateTenant_ServicerRoutedIsolation(t *testing.T) {
	svc := newTenantServiceWiredXKMS(t)
	grpcSvc := NewService(nil, nil, svc)

	resp, err := grpcSvc.CreateTenant(systemCallerCtx(), &pb.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
		Id:            "acme",
		Name:          "Acme Corp",
		IsolationType: "prefix",
	})
	require.NoError(t, err)
	assert.Equal(t, "acme", resp.Tenant.Id)
	assert.Equal(t, "Acme Corp", resp.Tenant.Name)
	assert.Equal(t, "prefix", resp.Tenant.IsolationType)

	// And it is retrievable with the isolation metadata preserved.
	getResp, err := grpcSvc.GetTenant(systemCallerCtx(), &pb.GetTenantRequest{TenantId: "acme"})
	require.NoError(t, err)
	assert.Equal(t, "acme", getResp.Tenant.Id)
	assert.Equal(t, "prefix", getResp.Tenant.IsolationType)
}

// TestUpdateTenantEntitlementsAndQuotas_ServicerRouted verifies the operator
// management RPCs round-trip through the gRPC handlers, the XKMSService
// servicer, and go-qrdb's TenantService (including the proto<->wire mapping of
// quotas and entitlements).
func TestUpdateTenantEntitlementsAndQuotas_ServicerRouted(t *testing.T) {
	svc := newTenantServiceWiredXKMS(t)
	grpcSvc := NewService(nil, nil, svc)
	ctx := systemCallerCtx()

	_, err := grpcSvc.CreateTenant(ctx, &pb.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(), Id: "acme", Name: "Acme", IsolationType: "prefix"})
	require.NoError(t, err)

	entResp, err := grpcSvc.UpdateTenantEntitlements(ctx, &pb.UpdateTenantEntitlementsRequest{
		TenantId: "acme",
		Entitlements: &pb.TenantEntitlements{
			AllowedIsolationModes: []string{"prefix", "volume"},
			AllowVolumeStorage:    true,
		},
	})
	require.NoError(t, err)
	require.NotNil(t, entResp.Tenant.Entitlements)
	assert.True(t, entResp.Tenant.Entitlements.AllowVolumeStorage)
	assert.Equal(t, []string{"prefix", "volume"}, entResp.Tenant.Entitlements.AllowedIsolationModes)

	quotaResp, err := grpcSvc.UpdateTenantQuotas(ctx, &pb.UpdateTenantQuotasRequest{
		TenantId: "acme",
		Quotas:   &pb.TenantQuotas{MaxDatabases: 9, MaxKeys: 250},
	})
	require.NoError(t, err)
	require.NotNil(t, quotaResp.Tenant.Quotas)
	assert.Equal(t, int64(9), quotaResp.Tenant.Quotas.MaxDatabases)
	assert.Equal(t, int64(250), quotaResp.Tenant.Quotas.MaxKeys)
}

// TestTenantRPCs_CrossTenantBinding proves a tenant-scoped caller cannot reach
// another tenant, cannot change even its own tenant's plan, and sees only its
// own tenant in ListTenants. The RBAC gate is disabled (nil authorizer) so the
// test isolates XKMSService's binding.
func TestTenantRPCs_CrossTenantBinding(t *testing.T) {
	xkmsSvc := newTenantServiceWiredXKMS(t)
	grpcSvc := NewService(nil, nil, xkmsSvc)
	system := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "so", TenantID: qrdbsdk.SystemTenantID})
	tenantA := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin-a", TenantID: "tenant-a"})

	for _, id := range []string{"tenant-a", "tenant-b"} {
		_, err := grpcSvc.CreateTenant(system, &pb.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(), Id: id, Name: id, IsolationType: "prefix"})
		require.NoError(t, err)
	}

	_, missing := grpcSvc.GetTenant(system, &pb.GetTenantRequest{TenantId: "no-such-tenant"})
	require.Equal(t, codes.NotFound, status.Code(missing))

	refusals := map[string]error{}
	createC := &pb.CreateTenantRequest{AdminUsername: testutil.FirstBootTenantAdmin, AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(), Id: "tenant-c", Name: "tenant-c", IsolationType: "prefix"}
	_, refusals["create"] = grpcSvc.CreateTenant(tenantA, createC)
	_, refusals["get"] = grpcSvc.GetTenant(tenantA, &pb.GetTenantRequest{TenantId: "tenant-b"})
	_, refusals["delete"] = grpcSvc.DeleteTenant(tenantA, &pb.DeleteTenantRequest{TenantId: "tenant-b"})
	_, refusals["own-entitlements"] = grpcSvc.UpdateTenantEntitlements(tenantA, &pb.UpdateTenantEntitlementsRequest{
		TenantId: "tenant-a", Entitlements: &pb.TenantEntitlements{AllowDedicatedRaft: true},
	})
	_, refusals["own-quotas"] = grpcSvc.UpdateTenantQuotas(tenantA, &pb.UpdateTenantQuotasRequest{
		TenantId: "tenant-a", Quotas: &pb.TenantQuotas{MaxKeys: 1_000_000},
	})
	for op, err := range refusals {
		assert.Equal(t, codes.NotFound, status.Code(err), op)
	}
	assert.Equal(t, status.Convert(missing).Message(), status.Convert(refusals["get"]).Message())

	_, err := grpcSvc.GetTenant(system, &pb.GetTenantRequest{TenantId: "tenant-c"})
	require.Equal(t, codes.NotFound, status.Code(err), "the refused create must leave no tenant record")
	allResp, err := grpcSvc.ListTenants(system, &pb.ListTenantsRequest{})
	require.NoError(t, err)
	for _, tenant := range allResp.Tenants {
		assert.NotEqual(t, "tenant-c", tenant.Id, "the refused create must leave no tenant record")
	}
	_, err = grpcSvc.CreateTenant(system, createC)
	require.NoError(t, err, "the same request from the system tenant creates the tenant")

	listResp, err := grpcSvc.ListTenants(tenantA, &pb.ListTenantsRequest{})
	require.NoError(t, err)
	require.Len(t, listResp.Tenants, 1)
	assert.Equal(t, "tenant-a", listResp.Tenants[0].Id)

	getResp, err := grpcSvc.GetTenant(tenantA, &pb.GetTenantRequest{TenantId: "tenant-a"})
	require.NoError(t, err)
	assert.Equal(t, "tenant-a", getResp.Tenant.Id)
}
