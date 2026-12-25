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
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/proto"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// rbacAdmin records the RBAC requests it receives and answers each with the
// entity the request describes.
type rbacAdmin struct {
	adminv1.UnimplementedAdminServiceServer

	mu   sync.Mutex
	seen []proto.Message
}

func (a *rbacAdmin) record(m proto.Message) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen = append(a.seen, proto.Clone(m))
}

func (a *rbacAdmin) requests() []proto.Message {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]proto.Message(nil), a.seen...)
}

func (a *rbacAdmin) CreateTenantUser(_ context.Context, req *adminv1.CreateTenantUserRequest) (*adminv1.User, error) {
	a.record(req)
	return &adminv1.User{Id: "user-1", Username: req.GetUsername(), TenantId: req.GetTenantId(), RoleIds: req.GetRoleIds(), Enabled: true, CreatedAt: "2026-12-01T08:30:00Z"}, nil
}

func (a *rbacAdmin) UpdateTenantUser(_ context.Context, req *adminv1.UpdateTenantUserRequest) (*adminv1.User, error) {
	a.record(req)
	return &adminv1.User{Id: req.GetUserId(), Username: req.GetUsername(), TenantId: req.GetTenantId(), RoleIds: req.GetRoleIds()}, nil
}

func (a *rbacAdmin) UpdateTenantRole(_ context.Context, req *adminv1.UpdateTenantRoleRequest) (*adminv1.Role, error) {
	a.record(req)
	return &adminv1.Role{Id: req.GetRoleId(), Name: req.GetName(), TenantId: req.GetTenantId(), Permissions: req.GetPermissions()}, nil
}

// serveAdminServer serves impl as the AdminService over TLS on a TCP port,
// with the codec the server selects from the registry (xkmsd's), and
// returns an SDK gRPC transport dialed to it.
func serveAdminServer(t *testing.T, impl adminv1.AdminServiceServer, cfg transport.Config) transport.Transport {
	t.Helper()
	serverTLS, clientTLS := adminTestTLS(t)
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(serverTLS)))
	adminv1.RegisterAdminServiceServer(srv, impl)
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	cfg.Address = lis.Addr().String()
	cfg.TLSConfig = clientTLS
	cfg.Timeout = 10 * time.Second
	tr, err := NewTransport(&cfg)
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// TestAdminRequest_RBACFieldsReachTheRPC proves that the SDK's RBAC requests
// reach AdminService with every field: the role IDs of a new or updated
// user, the tenant, and the ID of the user or role being updated, and that
// the returned entities decode into the SDK's types.
func TestAdminRequest_RBACFieldsReachTheRPC(t *testing.T) {
	srv := &rbacAdmin{}
	cl := admin.NewClient(serveAdminServer(t, srv, transport.Config{}))
	ctx := context.Background()

	user, err := cl.User().Create(ctx, "tenant-1", &admin.CreateUserRequest{Username: "alice", RoleIDs: []string{"role-1"}})
	require.NoError(t, err)
	assert.Equal(t, []string{"role-1"}, user.RoleIDs, "created user's roles")
	assert.Equal(t, "tenant-1", user.TenantID)
	assert.Equal(t, "2026-12-01T08:30:00Z", user.CreatedAt)

	updated, err := cl.User().Update(ctx, "tenant-1", &admin.UpdateUserRequest{ID: "user-1", Username: "alice2", RoleIDs: []string{"role-2"}})
	require.NoError(t, err)
	assert.Equal(t, "user-1", updated.ID)
	assert.Equal(t, []string{"role-2"}, updated.RoleIDs)

	role, err := cl.Role().Update(ctx, "tenant-1", &admin.UpdateRoleRequest{ID: "role-1", Name: "ops", Permissions: []string{"certs:list"}})
	require.NoError(t, err)
	assert.Equal(t, "role-1", role.ID)
	assert.Equal(t, "tenant-1", role.TenantID)

	want := []proto.Message{
		&adminv1.CreateTenantUserRequest{TenantId: "tenant-1", Username: "alice", RoleIds: []string{"role-1"}},
		&adminv1.UpdateTenantUserRequest{TenantId: "tenant-1", UserId: "user-1", Username: "alice2", RoleIds: []string{"role-2"}},
		&adminv1.UpdateTenantRoleRequest{TenantId: "tenant-1", RoleId: "role-1", Name: "ops", Permissions: []string{"certs:list"}},
	}
	got := srv.requests()
	require.Len(t, got, len(want))
	for i := range want {
		assert.True(t, proto.Equal(want[i], got[i]), "request %d: want %v, got %v", i, want[i], got[i])
	}
}
