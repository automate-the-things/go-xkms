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
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// TestAdminRequest_UnservedRPCIsRefusedLocally sends the admin operations
// AdminService does not define -- the tenant CA operations, which the REST
// API alone serves -- to an address nothing
// listens on. The transport must refuse them as unimplemented before it
// dials, rather than send a call no xkmsd can answer.
func TestAdminRequest_UnservedRPCIsRefusedLocally(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := lis.Addr().String()
	require.NoError(t, lis.Close())

	_, clientTLS := adminTestTLS(t)
	tr, err := NewTransport(&transport.Config{Address: addr, TLSConfig: clientTLS, Timeout: 5 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	calls := []struct{ service, method string }{
		{"admin.tenant.ca", "createRootCA"},
		{"admin.tenant.ca", "getRootCA"},
		{"admin.tenant.ca", "createIntermediateCA"},
		{"admin.tenant.ca", "listIntermediateCAs"},
		{"admin.tenant.ca", "caStatus"},
		{"admin.tenant.ca", "updateIntermediateCAStatus"},
	}
	for _, c := range calls {
		t.Run(c.service+"/"+c.method, func(t *testing.T) {
			_, err := tr.Request(context.Background(), c.service, c.method, map[string]string{"tenant_id": "t1"})
			require.Error(t, err)
			require.Truef(t, errors.IsUnimplemented(err), "want an unimplemented error, got %v", err)
		})
	}
}


// TestAdminRequest_TenantStatusUpdateIsSent checks that the tenant status
// update, which AdminService serves as UpdateTenantStatus, is not refused
// locally: the transport dials the server, so the call to an address nothing
// listens on fails as unavailable, not as unimplemented.
func TestAdminRequest_TenantStatusUpdateIsSent(t *testing.T) {
	rpc := transport.AdminRPC("admin.tenant", "updateStatus")
	require.Equal(t, "UpdateTenantStatus", rpc)
	require.True(t, adminRPCServed(rpc), "AdminService serves UpdateTenantStatus")
	require.False(t, restOnlyAdminRPCs[rpc], "UpdateTenantStatus must not be refused locally")

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := lis.Addr().String()
	require.NoError(t, lis.Close())

	_, clientTLS := adminTestTLS(t)
	tr, err := NewTransport(&transport.Config{Address: addr, TLSConfig: clientTLS, Timeout: 5 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	_, err = tr.Request(context.Background(), "admin.tenant", "updateStatus",
		map[string]string{"tenantId": "t1", "status": "suspended"})
	require.Error(t, err)
	require.Falsef(t, errors.IsUnimplemented(err), "the call must reach the dial, got %v", err)
}

// TestAdminRequest_ServedRPCsAreAdminServiceMethods checks the other side: an
// admin operation AdminService does define is still sent.
func TestAdminRequest_ServedRPCsAreAdminServiceMethods(t *testing.T) {
	for _, m := range adminv1.AdminService_ServiceDesc.Methods {
		require.Truef(t, adminRPCServed(m.MethodName), "%s is an AdminService method", m.MethodName)
	}
	require.False(t, adminRPCServed("CreateTenantRootCA"))
}
