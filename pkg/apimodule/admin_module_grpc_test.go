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

package apimodule

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	qrdbv1 "github.com/jeremyhahn/go-qrdb/sdk/go/proto/qrdb/v1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"
	"google.golang.org/protobuf/types/known/emptypb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
)

const adminGRPCServiceName = "trustedca.admin.v1.AdminService"

// fakeAdminGRPC answers GetStatus with a recognisable identity so a
// test can tell that the call reached it.
type fakeAdminGRPC struct {
	adminv1.UnimplementedAdminServiceServer
	// seenTenants, when set, records the tenant id of every GetTenant
	// call that reached the fake.
	seenTenants *[]string
}

const fakeAdminGRPCIdentity = "fake-admin-grpc-status"

func (f fakeAdminGRPC) GetTenant(_ context.Context, req *adminv1.GetTenantRequest) (*adminv1.TenantInfo, error) {
	if f.seenTenants != nil {
		*f.seenTenants = append(*f.seenTenants, req.GetTenantId())
	}
	return &adminv1.TenantInfo{Id: req.GetTenantId()}, nil
}

func (fakeAdminGRPC) GetStatus(context.Context, *emptypb.Empty) (*adminv1.CAStatus, error) {
	return &adminv1.CAStatus{Identity: fakeAdminGRPCIdentity, Initialized: true}, nil
}

// serveAdminGRPC registers m on a fresh gRPC server behind a bufconn
// listener and returns a client connection to it.
func serveAdminGRPC(t *testing.T, m *AdminModule) *grpc.ClientConn {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	srv := grpc.NewServer()
	m.RegisterGRPC(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	conn, err := grpc.NewClient("passthrough:///bufnet",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func nilAdminHTTP() http.Handler { return nil }

func TestAdminModule_RegisterGRPC_ServesAdminService(t *testing.T) {
	fake := fakeAdminGRPC{}
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return fake }))
	require.NoError(t, err)

	conn := serveAdminGRPC(t, m)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	resp, err := adminv1.NewAdminServiceClient(conn).GetStatus(ctx, &emptypb.Empty{})
	require.NoError(t, err)
	assert.Equal(t, fakeAdminGRPCIdentity, resp.GetIdentity())
	assert.True(t, resp.GetInitialized())
}

func TestAdminModule_RegisterGRPC_ComposingUnavailable(t *testing.T) {
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return nil }))
	require.NoError(t, err)

	conn := serveAdminGRPC(t, m)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	desc := adminv1.AdminService_ServiceDesc
	require.NotEmpty(t, desc.Methods)
	for _, md := range desc.Methods {
		full := "/" + desc.ServiceName + "/" + md.MethodName
		err := conn.Invoke(ctx, full, &emptypb.Empty{}, &emptypb.Empty{})
		assert.Equal(t, codes.Unavailable, status.Code(err), "%s: %v", full, err)
	}
	for i := range desc.Streams {
		sd := desc.Streams[i]
		full := "/" + desc.ServiceName + "/" + sd.StreamName
		cs, err := conn.NewStream(ctx, &sd, full)
		require.NoError(t, err, full)
		if sd.ClientStreams {
			_ = cs.CloseSend()
		} else {
			require.NoError(t, cs.SendMsg(&emptypb.Empty{}), full)
			require.NoError(t, cs.CloseSend(), full)
		}
		err = cs.RecvMsg(&emptypb.Empty{})
		assert.Equal(t, codes.Unavailable, status.Code(err), "%s: %v", full, err)
	}
}

func TestAdminModule_RegisterGRPC_WithoutOptionRegistersNothing(t *testing.T) {
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes)
	require.NoError(t, err)

	srv := grpc.NewServer()
	m.RegisterGRPC(srv)
	_, ok := srv.GetServiceInfo()[adminGRPCServiceName]
	assert.False(t, ok, "AdminService registered without WithAdminGRPCService")
}

func TestAdminModule_GRPCMethodsAllCarryPermission(t *testing.T) {
	desc := adminv1.AdminService_ServiceDesc
	require.Equal(t, adminGRPCServiceName, desc.ServiceName)

	svc := adminv1.File_api_proto_admin_proto.Services().ByName(
		protoreflect.Name("AdminService"))
	require.NotNil(t, svc)

	names := make([]string, 0, len(desc.Methods)+len(desc.Streams))
	for _, md := range desc.Methods {
		names = append(names, md.MethodName)
	}
	for _, sd := range desc.Streams {
		names = append(names, sd.StreamName)
	}
	require.NotEmpty(t, names)
	for _, name := range names {
		method := svc.Methods().ByName(protoreflect.Name(name))
		require.NotNil(t, method, name)
		opts, ok := method.Options().(*descriptorpb.MethodOptions)
		require.True(t, ok && opts != nil, "%s has no method options", name)
		perm, _ := proto.GetExtension(opts, qrdbv1.E_Permission).(string)
		assert.NotEmpty(t, perm, "%s declares no qrdb.v1.permission", name)
	}

	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return fakeAdminGRPC{} }))
	require.NoError(t, err)
	assert.Empty(t, m.PublicGRPCMethods(), "the admin plane admits no unauthenticated RPC")
}
