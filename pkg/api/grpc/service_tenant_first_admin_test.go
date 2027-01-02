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
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// dialTenantService serves grpcSvc's KeystoreService on an in-memory
// listener and returns go-xkms's own gRPC client transport connected to it:
// the path xkmsctl and the SDK take to create a tenant over gRPC.
func dialTenantService(t *testing.T, grpcSvc *Service) *grpctransport.Transport {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	// Stands in for the auth interceptor: every call is the platform's.
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(_ context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(systemCallerCtx(), req)
	}))
	pb.RegisterKeystoreServiceServer(srv, grpcSvc)
	go func() { _ = srv.Serve(lis) }()
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
		srv.Stop()
		_ = lis.Close()
	})
	return grpctransport.NewWithClient(transport.DefaultConfig(), pb.NewKeystoreServiceClient(conn))
}

// certNotAfter returns the NotAfter of a PEM certificate.
func certNotAfter(t *testing.T, certPEM string) time.Time {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return cert.NotAfter
}

// TestCreateTenant_GRPCTransportCarriesFirstAdmin proves a gRPC client can
// create a tenant: the transport sends the first admin's username and
// certificate, and the server creates the admin in the new tenant with the
// certificate key's thumbprint bound until the certificate's NotAfter.
func TestCreateTenant_GRPCTransportCarriesFirstAdmin(t *testing.T) {
	svc, admins := newTenantServiceWiredXKMSAdmins(t)
	tr := dialTenantService(t, NewService(nil, nil, svc))

	resp, err := tr.CreateTenant(systemCallerCtx(), &transport.CreateTenantRequest{
		ID:            "acme",
		Name:          "Acme",
		IsolationType: "prefix",
		AdminUsername: testutil.FirstBootTenantAdmin,
		AdminCertPEM:  testutil.FirstAdminCertPEM(),
	})
	require.NoError(t, err)
	require.Equal(t, "acme", resp.Tenant.ID)

	u, thumbprint, ok := admins.Admin("acme", testutil.FirstBootTenantAdmin)
	require.True(t, ok, "first admin not created in the new tenant")
	require.Equal(t, "acme", u.TenantID)
	sum, err := hex.DecodeString(testutil.FirstAdminKeyFingerprint())
	require.NoError(t, err)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum), thumbprint)

	notAfter, ok := admins.BindingNotAfter("acme", testutil.FirstBootTenantAdmin)
	require.True(t, ok)
	require.Equal(t, certNotAfter(t, testutil.FirstAdminCertPEM()).Unix(), notAfter)
}

// TestCreateTenant_GRPCFingerprintBindsWithNoEnd proves a create naming the
// admin's key by fingerprint binds it with no end.
func TestCreateTenant_GRPCFingerprintBindsWithNoEnd(t *testing.T) {
	svc, admins := newTenantServiceWiredXKMSAdmins(t)
	_, err := NewService(nil, nil, svc).CreateTenant(systemCallerCtx(), &pb.CreateTenantRequest{
		Id: "acme", Name: "Acme", IsolationType: "prefix",
		AdminUsername: testutil.FirstBootTenantAdmin, AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
	})
	require.NoError(t, err)
	notAfter, ok := admins.BindingNotAfter("acme", testutil.FirstBootTenantAdmin)
	require.True(t, ok)
	require.Zero(t, notAfter)
}

// TestCreateTenant_GRPCFirstAdminRefusals proves every create that does not
// name exactly one valid first admin key is refused InvalidArgument and
// creates neither the tenant nor a user.
func TestCreateTenant_GRPCFirstAdminRefusals(t *testing.T) {
	now := time.Now()
	expired, _ := testutil.FirstAdminCertPEMValid(now.Add(-48*time.Hour), now.Add(-time.Hour))
	notYet, _ := testutil.FirstAdminCertPEMValid(now.Add(time.Hour), now.Add(48*time.Hour))

	cases := map[string]*transport.CreateTenantRequest{
		"no admin":      {ID: "acme", Name: "Acme"},
		"no username":   {ID: "acme", Name: "Acme", AdminCertPEM: testutil.FirstAdminCertPEM()},
		"no key":        {ID: "acme", Name: "Acme", AdminUsername: testutil.FirstBootTenantAdmin},
		"not a cert":    {ID: "acme", Name: "Acme", AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: "not pem"},
		"expired cert":  {ID: "acme", Name: "Acme", AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: expired},
		"not yet valid": {ID: "acme", Name: "Acme", AdminUsername: testutil.FirstBootTenantAdmin, AdminCertPEM: notYet},
	}
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			svc, admins := newTenantServiceWiredXKMSAdmins(t)
			grpcSvc := NewService(nil, nil, svc)
			tr := dialTenantService(t, grpcSvc)

			_, err := tr.CreateTenant(systemCallerCtx(), req)
			require.Error(t, err)
			require.Equal(t, codes.InvalidArgument, status.Code(errorsUnwrapStatus(err)), "error: %v", err)
			require.Zero(t, admins.Count())
			_, getErr := grpcSvc.GetTenant(systemCallerCtx(), &pb.GetTenantRequest{TenantId: "acme"})
			require.Equal(t, codes.NotFound, status.Code(getErr))
		})
	}

	t.Run("fingerprint and cert", func(t *testing.T) {
		svc, admins := newTenantServiceWiredXKMSAdmins(t)
		_, err := NewService(nil, nil, svc).CreateTenant(systemCallerCtx(), &pb.CreateTenantRequest{
			Id: "acme", Name: "Acme",
			AdminUsername:       testutil.FirstBootTenantAdmin,
			AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
			AdminCertPem:        testutil.FirstAdminCertPEM(),
		})
		require.Equal(t, codes.InvalidArgument, status.Code(err))
		require.Zero(t, admins.Count())
	})
}

// errorsUnwrapStatus returns the gRPC status error inside a transport error.
func errorsUnwrapStatus(err error) error {
	for e := err; e != nil; {
		if _, ok := status.FromError(e); ok {
			return e
		}
		u, ok := e.(interface{ Unwrap() error })
		if !ok {
			return err
		}
		e = u.Unwrap()
	}
	return err
}
