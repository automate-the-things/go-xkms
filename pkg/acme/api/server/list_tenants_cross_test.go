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

//go:build !integration

package server

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// grantsRBAC grants exactly the listed permissions to any identity, so a
// test can give a system-tenant caller a role that holds tenants:list and
// nothing else.
type grantsRBAC struct {
	grants    map[string]bool
	requested []string
}

func (g *grantsRBAC) Authorize(_ context.Context, id *qrdbtransport.Identity, resource, action string) error {
	want := resource + ":" + action
	g.requested = append(g.requested, want)
	if id == nil || !g.grants[want] {
		return errTestDenied
	}
	return nil
}

func (g *grantsRBAC) ListPermissions(_ context.Context, _ *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (g *grantsRBAC) ListOwnPermissions(ctx context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return g.ListPermissions(ctx, nil)
}

func grantsGate(perms ...qrdbsdk.Permission) (*admin.PermissionGate, *grantsRBAC) {
	client := &grantsRBAC{grants: map[string]bool{}}
	for _, p := range perms {
		client.grants[string(p)] = true
	}
	return admin.NewPermissionGate(auth.NewAuthorizer(client), testLogger()), client
}

func listTenantsIdentity(tenantID string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{
		Subject: "lister", TenantID: tenantID, Roles: []string{"custom-lister"},
	})
}

// TestListTenants_SystemTenantNeedsCrossGrant_GRPC verifies a system-tenant
// caller whose role holds only tenants:list cannot enumerate every tenant over
// gRPC: like REST, the system tenant needs tenants:list:cross.
func TestListTenants_SystemTenantNeedsCrossGrant_GRPC(t *testing.T) {
	info := &grpc.UnaryServerInfo{FullMethod: adminv1.AdminService_ListTenants_FullMethodName}

	t.Run("system tenant with tenants:list only is denied", func(t *testing.T) {
		gate, client := grantsGate("tenants:list")
		interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())
		ran := false
		_, err := interceptor(listTenantsIdentity(qrdbsdk.SystemTenantID), nil, info, okHandler(&ran))
		require.Error(t, err)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
		assert.False(t, ran)
		assert.Equal(t, []string{string(qrdbsdk.PermissionTenantsListCross)}, client.requested)
	})

	t.Run("system tenant with tenants:list:cross is allowed", func(t *testing.T) {
		gate, _ := grantsGate(qrdbsdk.PermissionTenantsListCross)
		interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())
		ran := false
		_, err := interceptor(listTenantsIdentity(qrdbsdk.SystemTenantID), nil, info, okHandler(&ran))
		require.NoError(t, err)
		assert.True(t, ran)
	})

	t.Run("tenant-scoped caller lists with tenants:list", func(t *testing.T) {
		gate, client := grantsGate("tenants:list")
		interceptor := UnaryAuthorizationInterceptor(DefaultRoleMapping(), gate, testLogger())
		ran := false
		_, err := interceptor(listTenantsIdentity("tenant-a"), nil, info, okHandler(&ran))
		require.NoError(t, err)
		assert.True(t, ran)
		assert.Equal(t, []string{"tenants:list"}, client.requested)
	})
}

// TestListTenants_SystemTenantNeedsCrossGrant_MCP verifies the MCP mirror of
// ListTenants applies the same caller-dependent grant as gRPC.
func TestListTenants_SystemTenantNeedsCrossGrant_MCP(t *testing.T) {
	newServer := func(perms ...qrdbsdk.Permission) *MultiProtocolServer {
		gate, _ := grantsGate(perms...)
		s := &MultiProtocolServer{config: DefaultConfig(), logger: testLogger(), gate: gate}
		s.initMCPHandlers()
		return s
	}

	err := newServer("tenants:list").authorizeMCPMethod(listTenantsIdentity(qrdbsdk.SystemTenantID), "admin.listTenants")
	require.Error(t, err, "system tenant with tenants:list only must be denied")

	require.NoError(t, newServer(qrdbsdk.PermissionTenantsListCross).
		authorizeMCPMethod(listTenantsIdentity(qrdbsdk.SystemTenantID), "admin.listTenants"))
	require.NoError(t, newServer("tenants:list").
		authorizeMCPMethod(listTenantsIdentity("tenant-a"), "admin.listTenants"))
}

// eabRecordingTenantService records the request the gRPC CreateEAB handler
// hands the tenant service, the request whose fields the service stores as
// the EAB's binding.
type eabRecordingTenantService struct {
	*mockTenantService
	got *admin.CreateEABRequest
}

func (m *eabRecordingTenantService) CreateTenantEAB(ctx context.Context, tenantID string, req admin.CreateEABRequest) (*admin.CreateEABResponse, error) {
	m.got = &req
	return m.mockTenantService.CreateTenantEAB(ctx, tenantID, req)
}

// TestGRPC_CreateEAB_ForwardsMetadata verifies the gRPC CreateEAB handler
// passes the request's metadata to the tenant service, so the stored binding
// carries the value a device's endorse_device_id_meta_key lookup needs.
func TestGRPC_CreateEAB_ForwardsMetadata(t *testing.T) {
	svc := &eabRecordingTenantService{mockTenantService: &mockTenantService{
		createEABResp: &admin.CreateEABResponse{ID: "eab-1", MACKey: "mac", Algorithm: "HS256"},
	}}
	server := NewAdminServiceServer(&mockAdminService{}, svc, newTestLogger()).(*adminServiceServer)

	_, err := server.CreateEAB(context.Background(), &adminv1.CreateEABRequest{
		TenantId: "tenant-a",
		Purpose:  "endorse-01",
		Metadata: map[string]string{"device_id": "dev-42"},
	})
	require.NoError(t, err)
	require.NotNil(t, svc.got)
	assert.Equal(t, map[string]string{"device_id": "dev-42"}, svc.got.Metadata)
}
