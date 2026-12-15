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
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// TestAdminRequest_UnservedRPCIsRefusedLocally sends the admin operations
// AdminService does not define -- the tenant CA operations and the tenant
// status update, which the REST API alone serves -- to an address nothing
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
		{"admin.tenant.ca", "getIntermediateCA"},
		{"admin.tenant.ca", "caStatus"},
		{"admin.tenant.ca", "status"},
		{"admin.tenant.ca", "updateIntermediateCAStatus"},
		{"admin.tenant", "updateStatus"},
	}
	for _, c := range calls {
		t.Run(c.service+"/"+c.method, func(t *testing.T) {
			_, err := tr.Request(context.Background(), c.service, c.method, map[string]string{"tenant_id": "t1"})
			require.Error(t, err)
			require.Truef(t, errors.IsUnimplemented(err), "want an unimplemented error, got %v", err)
		})
	}
}


// TestAdminRequest_SDKTenantCAOpsRefusedLocally drives every tenant CA
// operation through the SDK's own client, so an operation name the
// REST-only list misses fails here: each must be refused as unimplemented
// before the transport dials an address nothing listens on.
func TestAdminRequest_SDKTenantCAOpsRefusedLocally(t *testing.T) {
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := lis.Addr().String()
	require.NoError(t, lis.Close())

	_, clientTLS := adminTestTLS(t)
	tr, err := NewTransport(&transport.Config{Address: addr, TLSConfig: clientTLS, Timeout: 5 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })

	ca := admin.NewClient(tr).TenantCA()
	ctx := context.Background()
	calls := map[string]func() error{
		"CreateRootCA": func() error {
			_, err := ca.CreateRootCA(ctx, "t1", &admin.CreateTenantRootCARequest{})
			return err
		},
		"CAStatus": func() error { _, err := ca.CAStatus(ctx, "t1"); return err },
		"CreateIntermediateCA": func() error {
			_, err := ca.CreateIntermediateCA(ctx, "t1", &admin.CreateTenantIntermediateCARequest{})
			return err
		},
		"ListIntermediateCAs":        func() error { _, err := ca.ListIntermediateCAs(ctx, "t1"); return err },
		"GetIntermediateCA":          func() error { _, err := ca.GetIntermediateCA(ctx, "t1", "ca1"); return err },
		"UpdateIntermediateCAStatus": func() error { return ca.UpdateIntermediateCAStatus(ctx, "t1", "ca1", "active") },
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			err := call()
			require.Error(t, err)
			require.Truef(t, errors.IsUnimplemented(err), "want an unimplemented error, got %v", err)
		})
	}
}

// TestAdminRequest_ServedRPCsAreAdminServiceMethods checks the other side: an
// admin operation AdminService does define is still sent.
func TestAdminRequest_ServedRPCsAreAdminServiceMethods(t *testing.T) {
	for _, m := range adminv1.AdminService_ServiceDesc.Methods {
		require.Truef(t, adminRPCServed(m.MethodName), "%s is an AdminService method", m.MethodName)
	}
	require.False(t, adminRPCServed("CreateTenantRootCA"))
}
