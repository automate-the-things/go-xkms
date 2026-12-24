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
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	adminserver "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// listedTenantID is the one tenant stubTenantLister holds.
const listedTenantID = "listed-tenant"

// stubTenantLister is the tenant service behind the real AdminService: it
// answers ListTenants alone, so a tenant in a reply proves the call passed
// every authorization check in front of it.
type stubTenantLister struct {
	admin.TenantService
}

func (stubTenantLister) ListTenants(context.Context, admin.ListTenantsRequest) ([]*admin.TenantInfo, *admin.Pagination, error) {
	return []*admin.TenantInfo{{ID: listedTenantID}}, &admin.Pagination{}, nil
}

// countingAdminService counts the ListTenants calls that reach the service,
// which tells a refusal by the node's chain from one by the service.
type countingAdminService struct {
	adminv1.AdminServiceServer
	reached *atomic.Int32
}

func (s countingAdminService) ListTenants(ctx context.Context, req *adminv1.ListTenantsRequest) (*adminv1.ListTenantsResponse, error) {
	s.reached.Add(1)
	return s.AdminServiceServer.ListTenants(ctx, req)
}

// TestUnifiedAPIServer_E2E_ListTenantsMCPToolGrants calls the MCP tool
// go-qrdb derives from AdminService.ListTenants on a real xkmsd server, as
// callers whose roles hold each combination of the two list grants.
//
// The node's chain requires the RPC's descriptor permission, tenants:list, of
// every caller, and the service behind it requires tenants:list:cross as well
// of a system-tenant caller. A role holding tenants:list:cross alone is
// therefore refused here, before the service runs, although the standalone
// admin listener admits it
// (TestListTenants_EffectivePermissionsPerListener, pkg/acme/api/server).
func TestUnifiedAPIServer_E2E_ListTenantsMCPToolGrants(t *testing.T) {
	const (
		tool                         = "trustedca_admin_v1_AdminService_ListTenants"
		declared  qrdbsdk.Permission = "tenants:list"
		cross                        = qrdbsdk.PermissionTenantsListCross
		tenantOne                    = "list-tenant-one"
	)

	var published atomic.Pointer[countingAdminService]
	module, err := apimodule.NewAdminModule(
		func() http.Handler { return http.NotFoundHandler() },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/accounts", Permission: "acme_accounts:list"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer {
			if svc := published.Load(); svc != nil {
				return *svc
			}
			return nil
		}))
	require.NoError(t, err)
	server, cfg, caFile := startGateTestServer(t, WithExtraModules(module))

	// The gate evaluates the node's own grants, as finalizeAdminModule
	// (cmd/xkmsd) wires it.
	logger := slog.New(slog.DiscardHandler)
	gate := admin.NewPermissionGate(auth.NewAuthorizer(server.QRDBClient().RBAC()), logger)
	reached := &atomic.Int32{}
	published.Store(&countingAdminService{
		AdminServiceServer: adminserver.NewAdminServiceServer(nil, stubTenantLister{}, logger,
			adminserver.WithPermissionGate(gate)),
		reached: reached,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	createGateTenant(ctx, t, server, tenantOne, true)
	createGateTenantUser(ctx, t, server, tenantOne, "confined-admin", qrdbsdk.RoleNameAdmin)

	for _, tc := range []struct {
		name     string
		username string
		tenant   string
		grants   []qrdbsdk.Permission
		admitted bool
		reached  int32
	}{
		{"system tenant with both", "lister-both", qrdbsdk.SystemTenantID,
			[]qrdbsdk.Permission{declared, cross}, true, 1},
		{"system tenant with the cross grant only is refused by the chain", "lister-cross", qrdbsdk.SystemTenantID,
			[]qrdbsdk.Permission{cross}, false, 0},
		{"system tenant with the declared grant only is refused by the service", "lister-declared", qrdbsdk.SystemTenantID,
			[]qrdbsdk.Permission{declared}, false, 1},
		{"confined administrator", "confined-admin", tenantOne, nil, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.grants != nil {
				createSystemUserHolding(ctx, t, server, tc.username, tc.grants...)
			}
			client := mcptool.NewClient(&apitransport.Config{
				Address:    fmt.Sprintf("localhost:%d", cfg.Server.MCPPort),
				TLSEnabled: true,
				TLSCAFile:  caFile,
				JWTToken:   mintTestSessionJWTForTenant(t, tc.username, tc.tenant),
			})
			require.Eventually(t, func() bool { return client.Connect(ctx) == nil },
				10*time.Second, 100*time.Millisecond, "MCP session for %s", tc.username)
			t.Cleanup(func() { _ = client.Close() })

			reached.Store(0)
			var reply struct {
				Tenants []struct {
					ID string `json:"id"`
				} `json:"tenants"`
			}
			err := client.CallTool(ctx, tool, nil, &reply)
			assert.Equal(t, tc.reached, reached.Load(), "calls that reached the service")
			if tc.admitted {
				require.NoError(t, err)
				require.Len(t, reply.Tenants, 1)
				assert.Equal(t, listedTenantID, reply.Tenants[0].ID)
				return
			}
			var rpcErr *mcptool.RPCError
			require.ErrorAs(t, err, &rpcErr)
			assert.Equal(t, qrdbsdk.MCPCodePermissionDenied, rpcErr.WireCode)
			assert.Empty(t, reply.Tenants)
		})
	}
}

// createSystemUserHolding creates username in the system tenant with one
// custom role that holds exactly grants. The system tenant's Admin and SO
// create the role; the SO holds roles:create.
func createSystemUserHolding(ctx context.Context, t *testing.T, server *Server, username string, grants ...qrdbsdk.Permission) {
	t.Helper()
	permissions := make([]string, len(grants))
	for i, p := range grants {
		permissions[i] = p.String()
	}
	roleCtx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(ctx, &qrdbsdk.Identity{
		Subject:  "seed-security-officer",
		TenantID: qrdbsdk.SystemTenantID,
		Roles: []string{
			qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin),
			qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameSO),
		},
	}), qrdbsdk.SystemTenantID)
	role, err := server.QRDBClient().Roles().CreateRole(roleCtx, &qrdbtransport.CreateRoleRequest{
		Name:        username + "-role",
		TenantID:    qrdbsdk.SystemTenantID,
		Permissions: permissions,
	})
	require.NoError(t, err, "create the role of %s", username)
	_, err = server.qrdbNode.Services().User.CreateUser(ctx, &qrdbsdk.CreateUserRequest{
		Username:             username,
		WithoutEmailLoginKey: true,
		TenantID:             qrdbsdk.SystemTenantID,
		RoleIDs:              []string{role.ID},
	})
	require.NoError(t, err, "create %s", username)
}
