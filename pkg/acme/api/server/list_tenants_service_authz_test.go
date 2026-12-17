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
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
)

// TestAdminServiceServer_ListTenants_CrossGrantInService verifies the
// service itself, with no interceptor in front of it, refuses a system-tenant
// caller that lacks tenants:list:cross. The unified listeners authorize
// ListTenants by its static tenants:list descriptor permission and dispatch
// gRPC and MCP calls straight to this service, so the service is where the
// caller-dependent grant must hold.
func TestAdminServiceServer_ListTenants_CrossGrantInService(t *testing.T) {
	tenants := func() *mockTenantService {
		return &mockTenantService{
			tenants: []*admin.TenantInfo{
				{ID: "tenant-a", Name: "Tenant A"},
				{ID: "tenant-b", Name: "Tenant B"},
			},
			pagination: &admin.Pagination{Page: 1, PerPage: 20, Total: 2},
		}
	}
	list := func(ctx context.Context, opts ...AdminServiceServerOption) (*adminv1.ListTenantsResponse, error) {
		srv := NewAdminServiceServer(&mockAdminService{}, tenants(), newTestLogger(), opts...)
		return srv.ListTenants(ctx, &adminv1.ListTenantsRequest{})
	}

	t.Run("system tenant with tenants:list only is denied", func(t *testing.T) {
		gate, client := grantsGate("tenants:list")
		resp, err := list(listTenantsIdentity(qrdbsdk.SystemTenantID), WithPermissionGate(gate))
		require.Error(t, err)
		assert.Nil(t, resp)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
		assert.Equal(t, []string{string(qrdbsdk.PermissionTenantsListCross)}, client.requested)
	})

	t.Run("system tenant with tenants:list:cross lists every tenant", func(t *testing.T) {
		gate, _ := grantsGate(qrdbsdk.PermissionTenantsListCross)
		resp, err := list(listTenantsIdentity(qrdbsdk.SystemTenantID), WithPermissionGate(gate))
		require.NoError(t, err)
		assert.Len(t, resp.Tenants, 2)
	})

	t.Run("system tenant without a gate is denied", func(t *testing.T) {
		_, err := list(listTenantsIdentity(qrdbsdk.SystemTenantID))
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
	})

	t.Run("caller with no identity is unauthenticated", func(t *testing.T) {
		gate, client := grantsGate(qrdbsdk.PermissionTenantsListCross)
		_, err := list(context.Background(), WithPermissionGate(gate))
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
		assert.Empty(t, client.requested)
	})

	t.Run("tenant-scoped caller needs no cross grant", func(t *testing.T) {
		gate, client := grantsGate()
		_, err := list(listTenantsIdentity("tenant-a"), WithPermissionGate(gate))
		require.NoError(t, err)
		assert.Empty(t, client.requested, "a confined caller must not be asked for the cross grant")
	})
}
