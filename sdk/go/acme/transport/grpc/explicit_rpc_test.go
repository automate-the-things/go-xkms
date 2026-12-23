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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// TestAdminRequest_ExplicitAdminRPCReachesServer pins that the local refusal
// covers only the SDK operations known to be served by REST alone: an
// AdminService RPC the caller names explicitly, one this SDK's descriptors
// lack (a newer xkmsd may serve it) or even a REST-only name, is sent and
// the server answers it.
func TestAdminRequest_ExplicitAdminRPCReachesServer(t *testing.T) {
	tr, received := serveCustomService(t)
	ctx := context.Background()

	newer := "/" + transport.AdminServiceName + "/RotateTenantKeys"
	_, err := tr.Request(ctx, ServiceAdmin, newer, map[string]string{"tenant_id": "t1"})
	require.NoError(t, err, "an explicitly named RPC must reach the server")

	named := transport.AdminServiceName + "/CreateTenantRootCA"
	_, err = tr.Request(ctx, ServiceAdmin, named, map[string]string{"tenant_id": "t1"})
	require.NoError(t, err, "an explicitly named RPC must reach the server")

	calls := received()
	require.Len(t, calls, 2)
	require.Equal(t, newer, calls[0].method)
	require.Equal(t, "/"+named, calls[1].method)
}

// TestAdminRequest_UnknownSDKOperationReachesServer pins that an SDK
// operation outside the REST-only set is sent even when this SDK's
// descriptors lack its RPC, so the server decides.
func TestAdminRequest_UnknownSDKOperationReachesServer(t *testing.T) {
	tr, received := serveCustomService(t)

	_, err := tr.Request(context.Background(), "admin.tenant", "rotateKeys", map[string]string{"tenant_id": "t1"})
	require.NoError(t, err)

	calls := received()
	require.Len(t, calls, 1)
	require.Equal(t, "/"+transport.AdminServiceName+"/"+transport.AdminRPC("admin.tenant", "rotateKeys"), calls[0].method)
}

// TestAdminRequest_TenantStatusUpdateReachesServer pins that the tenant
// status update, which AdminService now serves as UpdateTenantStatus, is
// sent over gRPC with its tenant and status rather than refused locally.
func TestAdminRequest_TenantStatusUpdateReachesServer(t *testing.T) {
	tr, received := serveCustomService(t)

	_, err := tr.Request(context.Background(), "admin.tenant", "updateStatus",
		map[string]string{"tenant_id": "t1", "status": "suspended"})
	require.NoError(t, err, "the tenant status update must reach the server")

	calls := received()
	require.Len(t, calls, 1)
	require.Equal(t, "/"+transport.AdminServiceName+"/UpdateTenantStatus", calls[0].method)
	require.Equal(t, "t1", calls[0].body["tenant_id"])
	require.Equal(t, "suspended", calls[0].body["status"])
}
