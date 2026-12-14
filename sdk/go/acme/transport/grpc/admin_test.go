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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	// xkmsd's gRPC "json" codec registers itself, as in the daemon.
	_ "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

var adminTestStarted = time.Date(2026, 12, 1, 8, 30, 0, 0, time.UTC)

// statusAdmin answers GetStatus and refuses GetTenant with NotFound, naming
// the tenant it was asked for.
type statusAdmin struct {
	adminv1.UnimplementedAdminServiceServer
}

func (statusAdmin) GetStatus(context.Context, *emptypb.Empty) (*adminv1.CAStatus, error) {
	return &adminv1.CAStatus{
		Identity:      "ca.example",
		Initialized:   true,
		KeyAlgorithm:  "ECDSA-P256",
		SignatureAlgo: "ECDSAWithSHA256",
		RootCa:        "root",
		StartedAt:     timestamppb.New(adminTestStarted),
	}, nil
}

func (statusAdmin) GetTenant(_ context.Context, req *adminv1.GetTenantRequest) (*adminv1.TenantInfo, error) {
	return nil, status.Error(codes.NotFound, "tenant "+req.GetTenantId()+" not found")
}

// adminTestTLS returns a server certificate for 127.0.0.1 and localhost and
// a client configuration that trusts only it.
func adminTestTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "xkmsd"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	server = &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
	}
	client = &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS13}
	return server, client
}

// serveAdminGRPC serves xkmsd's own AdminService registration
// (pkg/apimodule) on lis as the unified listener does: the server selects
// its codec from the registry by the request's content subtype, so the
// "json" codec it picks is the one xkmsd registers (pkg/acme/api/server).
// The SDK registers none: its client forces its own codec per call.
func serveAdminGRPC(t *testing.T, lis net.Listener, serverTLS *tls.Config) {
	t.Helper()
	module, err := apimodule.NewAdminModule(func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/status", Permission: "admin:status"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer { return statusAdmin{} }))
	require.NoError(t, err)
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(serverTLS)))
	module.RegisterGRPC(srv)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
}

// newAdminGRPCTransports returns an SDK gRPC transport dialed to xkmsd's
// admin service over TCP and one dialed over a unix socket.
func newAdminGRPCTransports(t *testing.T) map[string]transport.Transport {
	t.Helper()
	serverTLS, clientTLS := adminTestTLS(t)

	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	serveAdminGRPC(t, tcp, serverTLS)

	sock := filepath.Join(t.TempDir(), "xkmsd.sock")
	unix, err := net.Listen("unix", sock)
	require.NoError(t, err)
	serveAdminGRPC(t, unix, serverTLS)

	out := map[string]transport.Transport{}
	for name, addr := range map[string]string{
		// xkmsctl acme strips grpc:// and grpcs:// before the SDK sees the
		// address (cmd/xkmsctl/acme.go).
		"tcp":  tcp.Addr().String(),
		"unix": "unix://" + sock,
	} {
		tr, err := NewTransport(&transport.Config{Address: addr, TLSConfig: clientTLS, Timeout: 10 * time.Second})
		require.NoError(t, err)
		t.Cleanup(func() { assert.NoError(t, tr.Close()) })
		out[name] = tr
	}
	return out
}

// TestAdminRequest_ServesAdminClientOverGRPC proves that the SDK admin
// client, as xkmsctl acme uses it, is served by xkmsd's AdminService over
// gRPC on TCP and on the unix socket: the request goes through the SDK's
// forced JSON codec and the result, in xkmsd's proto field names, decodes
// into the SDK's types.
func TestAdminRequest_ServesAdminClientOverGRPC(t *testing.T) {
	for name, tr := range newAdminGRPCTransports(t) {
		t.Run(name, func(t *testing.T) {
			got, err := admin.NewClient(tr).Status().Status(context.Background())
			require.NoError(t, err)
			assert.Equal(t, "ca.example", got.Identity)
			assert.True(t, got.Initialized)
			assert.Equal(t, "ECDSA-P256", got.KeyAlgorithm)
			assert.Equal(t, "ECDSAWithSHA256", got.SignatureAlgo, "proto signature_algo reaches CAStatus.SignatureAlgo")
			assert.Equal(t, "root", got.RootCA)
			assert.True(t, adminTestStarted.Equal(got.StartedAt), "started_at = %v", got.StartedAt)
		})
	}
}

// TestAdminRequest_GRPCErrorKeepsItsClass proves that a request carrying a
// field the RPC's message lacks still reaches the RPC (xkmsd's codec drops
// unknown fields), and that the RPC's status code comes back as the SDK
// error class.
func TestAdminRequest_GRPCErrorKeepsItsClass(t *testing.T) {
	for name, tr := range newAdminGRPCTransports(t) {
		t.Run(name, func(t *testing.T) {
			_, err := tr.Request(context.Background(), "admin.tenant", "get",
				map[string]interface{}{"tenant_id": "t-7", "not_a_proto_field": true})
			require.Error(t, err)
			assert.True(t, errors.IsNotFound(err), "want NotFound, got %v", err)
			assert.Contains(t, errors.Message(err), "tenant t-7 not found")
		})
	}
}
