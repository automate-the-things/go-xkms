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

package trustedca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/emptypb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	// xkmsd's gRPC "json" codec registers itself, as in the daemon.
	_ "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

// grpcStatusAdmin answers GetStatus only.
type grpcStatusAdmin struct {
	adminv1.UnimplementedAdminServiceServer
}

func (grpcStatusAdmin) GetStatus(context.Context, *emptypb.Empty) (*adminv1.CAStatus, error) {
	return &adminv1.CAStatus{Identity: "ca.example", Initialized: true}, nil
}

// serveXKMSDAdminGRPC serves xkmsd's own AdminService registration
// (pkg/apimodule; the server selects xkmsd's registered json codec, as
// the daemon does) over TLS on a TCP port and
// returns its bare host:port, as xkmsctl passes grpcs://host:port to the
// SDK, with a client TLS configuration that trusts it.
func serveXKMSDAdminGRPC(t *testing.T) (string, *tls.Config) {
	t.Helper()
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	serverCert := certSource.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(certSource.Certificate())
	certSource.Close()

	module, err := apimodule.NewAdminModule(func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/status", Permission: "admin:status"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer { return grpcStatusAdmin{} }))
	require.NoError(t, err)
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12})))
	module.RegisterGRPC(srv)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)

	return lis.Addr().String(), &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
}

// TestNewAdminClient_ServesAdminPlaneOverGRPC proves the admin client reaches
// xkmsd's gRPC AdminService from the address and options NewClient refuses:
// the ACME protocol has no gRPC binding, the admin plane has one.
func TestNewAdminClient_ServesAdminPlaneOverGRPC(t *testing.T) {
	addr, clientTLS := serveXKMSDAdminGRPC(t)

	_, err := NewClient(addr, WithTLSConfig(clientTLS))
	require.Error(t, err, "NewClient has no gRPC binding for the ACME protocol")
	assert.True(t, errors.IsUnimplemented(err), "want Unimplemented, got %v", err)

	cl, closeFn, err := NewAdminClient(addr, WithTLSConfig(clientTLS))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, closeFn()) })

	got, err := cl.Status().Status(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ca.example", got.Identity)
	assert.True(t, got.Initialized)
}

// TestNewAdminClient_RefusesEmptyAddress pins that a network transport needs
// an address, as NewClient does.
func TestNewAdminClient_RefusesEmptyAddress(t *testing.T) {
	_, _, err := NewAdminClient("")
	require.Error(t, err)
	assert.True(t, errors.IsInvalidInput(err), "want InvalidInput, got %v", err)
}
