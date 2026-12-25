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

package main

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/types/known/emptypb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	// xkmsd's gRPC "json" codec registers itself, as in the daemon.
	_ "github.com/jeremyhahn/go-xkms/pkg/acme/api/server"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
)

// connectStatusAdmin answers GetStatus only.
type connectStatusAdmin struct {
	adminv1.UnimplementedAdminServiceServer
}

func (connectStatusAdmin) GetStatus(context.Context, *emptypb.Empty) (*adminv1.CAStatus, error) {
	return &adminv1.CAStatus{Identity: "ca.example", Initialized: true}, nil
}

// serveAdminGRPC serves xkmsd's own AdminService registration over TLS on a
// TCP port and returns its host:port and the path of a CA file that trusts
// it.
func serveAdminGRPC(t *testing.T) (string, string) {
	t.Helper()
	certSource := httptest.NewTLSServer(http.NotFoundHandler())
	serverCert := certSource.TLS.Certificates[0]
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certSource.Certificate().Raw})
	certSource.Close()
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	module, err := apimodule.NewAdminModule(func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/status", Permission: "admin:status"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer { return connectStatusAdmin{} }))
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{serverCert}, MinVersion: tls.VersionTLS12,
	})))
	module.RegisterGRPC(srv)

	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String(), caFile
}

// TestConnectACMEAdmin_ServesAdminPlaneOverGRPC proves "xkmsctl acme" reaches
// xkmsd's gRPC AdminService at a grpcs:// address: the ACME protocol has no
// gRPC binding, the admin plane has one.
func TestConnectACMEAdmin_ServesAdminPlaneOverGRPC(t *testing.T) {
	addr, caFile := serveAdminGRPC(t)
	resetACMEConnectionFlags(t)
	acmeServerFlag = "grpcs://" + addr

	cl, closeFn, err := connectACMEAdmin(&Config{TLSCACert: caFile})
	if err != nil {
		t.Fatalf("connectACMEAdmin = %v", err)
	}
	t.Cleanup(func() {
		if err := closeFn(); err != nil {
			t.Errorf("close: %v", err)
		}
	})

	got, err := cl.Status().Status(context.Background())
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if got.Identity != "ca.example" || !got.Initialized {
		t.Fatalf("status = %+v, want ca.example initialized", got)
	}
}

// TestACMEGRPCSelected pins which flag combinations take the gRPC path.
func TestACMEGRPCSelected(t *testing.T) {
	cases := []struct {
		server, transport string
		want              bool
	}{
		{"grpc://h:1", "", true},
		{"grpcs://h:1", "", true},
		{"h:1", "", true},
		{"h:1", "grpc", true},
		{"h:1", "rest", false},
		{"h:1", "mcp", false},
		{"https://h:1", "", false},
		{"quic://h:1", "", false},
		{"mcps://h:1", "", false},
	}
	for _, tc := range cases {
		resetACMEConnectionFlags(t)
		acmeServerFlag, acmeTransportFlag = tc.server, tc.transport
		if got := acmeGRPCSelected(); got != tc.want {
			t.Errorf("acmeGRPCSelected(%q, %q) = %v, want %v", tc.server, tc.transport, got, tc.want)
		}
	}
}
