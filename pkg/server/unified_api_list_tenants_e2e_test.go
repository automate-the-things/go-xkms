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

package server

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	adminserver "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
	"github.com/jeremyhahn/go-xkms/pkg/testing/fipstest"
)

// listTenantsStub is the tenant service behind the AdminService of
// TestUnifiedAPIServer_E2E_ListTenantsGrants. Only ListTenants answers; it
// counts the calls that got past every permission check.
type listTenantsStub struct {
	admin.TenantService
	calls atomic.Int32
}

func (s *listTenantsStub) ListTenants(context.Context, admin.ListTenantsRequest) ([]*admin.TenantInfo, *admin.Pagination, error) {
	s.calls.Add(1)
	return []*admin.TenantInfo{}, &admin.Pagination{}, nil
}

// TestUnifiedAPIServer_E2E_ListTenantsGrants calls AdminService.ListTenants on
// a real xkmsd server as callers holding custom roles, over the unified gRPC
// listener and through the MCP tool go-qrdb derives from the RPC. The two
// agree on every role: go-qrdb's chain asks for the permission the descriptor
// declares, tenants:list, and the service then asks a system-tenant caller
// for tenants:list:cross as well.
//
// A system-tenant role holding only tenants:list:cross is therefore refused
// here, while the standalone ACME admin listener admits it
// (TestListTenants_EffectivePermissionsPerListener, pkg/acme/api/server).
// That difference is kept on purpose (docs/acme-issuance/api.md).
func TestUnifiedAPIServer_E2E_ListTenantsGrants(t *testing.T) {
	// In FIPS mode go-qrdb separates duties and its admin cannot create a role.
	if !fipstest.OutsideFIPS(t) {
		return
	}
	const (
		listOwn     = qrdbsdk.Permission("tenants:list")
		listAll     = qrdbsdk.PermissionTenantsListCross
		unrelated   = qrdbsdk.PermissionKeysList
		tenant      = "list-tenant-a"
		listTenants = "trustedca_admin_v1_AdminService_ListTenants"
	)

	var published atomic.Pointer[adminv1.AdminServiceServer]
	adminModule, err := apimodule.NewAdminModule(
		func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/accounts", Permission: qrdbsdk.PermissionACMEAccountsList}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer {
			if s := published.Load(); s != nil {
				return *s
			}
			return nil
		}))
	require.NoError(t, err)

	server, cfg, caFile := startGateTestServer(t, WithExtraModules(adminModule))
	tenants := &listTenantsStub{}
	service := adminserver.NewAdminServiceServer(nil, tenants, slog.New(slog.DiscardHandler),
		adminserver.WithPermissionGate(admin.NewPermissionGate(auth.NewAuthorizer(server.QRDBClient().RBAC()), slog.New(slog.DiscardHandler))))
	published.Store(&service)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	createGateTenant(ctx, t, server, tenant, true)

	caPEM, err := os.ReadFile(caFile)
	require.NoError(t, err)
	pool := x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(caPEM))
	conn, err := grpc.NewClient(fmt.Sprintf("localhost:%d", cfg.Server.GRPCPort),
		grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12})))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	// Wait for both listeners, so that no case below is the first to dial.
	require.Eventually(t, func() bool {
		conn.Connect()
		return conn.GetState() == connectivity.Ready
	}, 10*time.Second, 100*time.Millisecond, "gRPC listener")
	const probe = "listener-probe"
	createCustomRoleUser(ctx, t, server, tenant, probe, unrelated)
	probeClient := mcptool.NewClient(&apitransport.Config{
		Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
		TLSEnabled: true,
		TLSCAFile:  caFile,
		JWTToken:   mintTestSessionJWTForTenant(t, probe, tenant),
	})
	t.Cleanup(func() { _ = probeClient.Close() })
	require.Eventually(t, func() bool { return probeClient.Connect(ctx) == nil },
		10*time.Second, 100*time.Millisecond, "MCP listener")

	for _, tc := range []struct {
		name     string
		tenant   string
		grants   []qrdbsdk.Permission
		admitted bool
	}{
		{"system-both", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{listOwn, listAll}, true},
		{"system-cross-only", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{listAll}, false},
		{"system-declared-only", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{listOwn}, false},
		{"system-neither", qrdbsdk.SystemTenantID, []qrdbsdk.Permission{unrelated}, false},
		{"confined-declared", tenant, []qrdbsdk.Permission{listOwn}, true},
		{"confined-neither", tenant, []qrdbsdk.Permission{unrelated}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			createCustomRoleUser(ctx, t, server, tc.tenant, tc.name, tc.grants...)
			token := mintTestSessionJWTForTenant(t, tc.name, tc.tenant)

			before := tenants.calls.Load()
			_, err := adminv1.NewAdminServiceClient(conn).ListTenants(
				metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+token), &adminv1.ListTenantsRequest{})
			if tc.admitted {
				require.NoError(t, err, "gRPC")
				assert.Equal(t, before+1, tenants.calls.Load(), "gRPC must reach the tenant service")
			} else {
				assert.Equal(t, codes.PermissionDenied, status.Code(err), "gRPC: %v", err)
				assert.Equal(t, before, tenants.calls.Load(), "a refused gRPC call must not reach the tenant service")
			}

			client := mcptool.NewClient(&apitransport.Config{
				Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
				TLSEnabled: true,
				TLSCAFile:  caFile,
				JWTToken:   token,
			})
			require.NoError(t, client.Connect(ctx), "any valid session opens an MCP session")
			t.Cleanup(func() { _ = client.Close() })
			before = tenants.calls.Load()
			err = client.CallTool(ctx, listTenants, nil, nil)
			if tc.admitted {
				require.NoError(t, err, "MCP")
				assert.Equal(t, before+1, tenants.calls.Load(), "MCP must reach the tenant service")
			} else {
				var rpcErr *mcptool.RPCError
				require.ErrorAs(t, err, &rpcErr, "MCP")
				require.Equal(t, qrdbsdk.MCPCodePermissionDenied, rpcErr.WireCode, "MCP must refuse for want of the permission: %v", err)
				assert.Equal(t, before, tenants.calls.Load(), "a refused MCP call must not reach the tenant service")
			}
		})
	}
}

// createCustomRoleUser creates username in tenant, holding one custom role
// with exactly perms.
func createCustomRoleUser(ctx context.Context, t *testing.T, server *Server, tenant, username string, perms ...qrdbsdk.Permission) {
	t.Helper()
	adminCtx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "seed-admin",
		TenantID: tenant,
		Roles:    []string{qrdbsdk.SystemRoleID(tenant, qrdbsdk.RoleNameAdmin)},
	}), tenant)
	names := make([]string, 0, len(perms))
	for _, perm := range perms {
		names = append(names, string(perm))
	}
	role, err := server.QRDBClient().Roles().CreateRole(adminCtx, &qrdbtransport.CreateRoleRequest{
		Name: "role-" + username, TenantID: tenant, Permissions: names,
	})
	require.NoError(t, err, "create the role of %s", username)
	_, err = server.qrdbNode.Services().User.CreateUser(adminCtx, &qrdbsdk.CreateUserRequest{
		Username:             username,
		WithoutEmailLoginKey: true,
		TenantID:             tenant,
		RoleIDs:              []string{role.ID},
	})
	require.NoError(t, err, "create %s in %s", username, tenant)
}
