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

package mcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/timestamppb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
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

// newAdminMCPTransport serves xkmsd's own admin MCP tools (pkg/apimodule) on
// a streamable HTTP endpoint and returns an SDK MCP transport dialed to it.
func newAdminMCPTransport(t *testing.T) transport.Transport {
	t.Helper()
	module, err := apimodule.NewAdminModule(func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/status", Permission: "admin:status"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer { return statusAdmin{} }))
	require.NoError(t, err)
	srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
	module.RegisterMCP(srv)
	ts := httptest.NewServer(mcpserver.NewStreamableHTTPServer(srv))
	t.Cleanup(ts.Close)

	tr, err := NewTransport(&transport.Config{Address: ts.URL})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })
	return tr
}

// TestAdminRequest_BareAddressWithTLSConnectsOverTLS proves the address
// xkmsctl hands the SDK for mcps://host:port (the bare host:port, TLS
// material in Config.TLSConfig) opens the admin MCP session over TLS. xkmsd
// serves MCP only over TLS; a plain HTTP request there is answered 400.
func TestAdminRequest_BareAddressWithTLSConnectsOverTLS(t *testing.T) {
	module, err := apimodule.NewAdminModule(func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/status", Permission: "admin:status"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer { return statusAdmin{} }))
	require.NoError(t, err)
	srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
	module.RegisterMCP(srv)
	ts := httptest.NewTLSServer(mcpserver.NewStreamableHTTPServer(srv))
	t.Cleanup(ts.Close)

	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	tr, err := NewTransport(&transport.Config{
		Address:   strings.TrimPrefix(ts.URL, "https://"),
		TLSConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, tr.Close()) })

	got, err := admin.NewClient(tr).Status().Status(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ca.example", got.Identity)
}

// TestAdminRequest_ServesAdminClientOverMCPSession proves the SDK admin
// client reaches xkmsd's admin MCP tools: the transport opens an MCP session,
// calls the RPC's tool and hands the client proto field names it decodes.
func TestAdminRequest_ServesAdminClientOverMCPSession(t *testing.T) {
	client := admin.NewClient(newAdminMCPTransport(t))

	got, err := client.Status().Status(context.Background())
	require.NoError(t, err)
	assert.Equal(t, "ca.example", got.Identity)
	assert.True(t, got.Initialized)
	assert.Equal(t, "ECDSA-P256", got.KeyAlgorithm)
	assert.Equal(t, "ECDSAWithSHA256", got.SignatureAlgo, "proto signature_algo reaches CAStatus.SignatureAlgo")
	assert.Equal(t, "root", got.RootCA)
	assert.True(t, adminTestStarted.Equal(got.StartedAt), "started_at = %v", got.StartedAt)
}

// TestAdminRequest_ToolErrorKeepsItsClass proves a request field the proto
// lacks is dropped (as xkmsd's gRPC codec drops it) and a classified tool
// error reaches the caller as the SDK error of the same class.
func TestAdminRequest_ToolErrorKeepsItsClass(t *testing.T) {
	tr := newAdminMCPTransport(t)

	_, err := tr.Request(context.Background(), "admin.tenant", "get",
		map[string]interface{}{"tenant_id": "t-7", "not_a_proto_field": true})
	require.Error(t, err)
	assert.True(t, errors.IsNotFound(err), "want NotFound, got %v", err)
	assert.Contains(t, errors.Message(err), "tenant t-7 not found")
}

// TestAdminToolMethod_NamesAnAdminTool pins every RPC the SDK admin client
// resolves to the tool xkmsd registers for it: mcptool.ToolName of the
// method adminToolMethod returns is a tool the admin module serves.
func TestAdminToolMethod_NamesAnAdminTool(t *testing.T) {
	module, err := apimodule.NewAdminModule(func() http.Handler { return nil },
		[]apimodule.AdminRoute{{Method: http.MethodGet, Path: "/admin/status", Permission: "admin:status"}},
		apimodule.WithAdminGRPCService(func() adminv1.AdminServiceServer { return statusAdmin{} }))
	require.NoError(t, err)
	srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
	module.RegisterMCP(srv)
	tools := srv.ListTools()

	for _, md := range adminv1.AdminService_ServiceDesc.Methods {
		desc, err := adminMethod("admin", md.MethodName)
		require.NoError(t, err, md.MethodName)
		name := mcptool.ToolName(adminToolMethod(desc))
		assert.Contains(t, tools, name, "%s has no admin tool", md.MethodName)
	}

	// Short names the SDK admin client uses resolve to their RPC's tool.
	for _, tc := range []struct{ service, method, tool string }{
		{"admin.status", "status", "xkms_admin_getStatus"},
		{"admin.role", "create", "xkms_admin_createTenantRole"},
		{"admin.tenant", "list", "xkms_admin_listTenants"},
	} {
		desc, err := adminMethod(tc.service, tc.method)
		require.NoError(t, err)
		assert.Equal(t, tc.tool, mcptool.ToolName(adminToolMethod(desc)))
	}

	_, err = adminMethod("admin.tenant", "noSuchMethod")
	assert.True(t, errors.IsInvalidInput(err), "want InvalidInput, got %v", err)
}
