// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package keyops_parity_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	mcpapi "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	mcptransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/mcp"
	quictransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	unixtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/unix"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// keyCreator is what a client transport offers to create a key under a name
// the caller chose.
type keyCreator interface {
	Connect(ctx context.Context) error
	Close() error
	GenerateKey(ctx context.Context, req *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error)
	GetImportParameters(ctx context.Context, req *transport.GetImportParametersRequest) (*transport.GetImportParametersResponse, error)
	WrapKey(ctx context.Context, req *transport.WrapKeyRequest) (*transport.WrapKeyResponse, error)
	ImportKey(ctx context.Context, req *transport.ImportKeyRequest) (*transport.ImportKeyResponse, error)
	CopyKey(ctx context.Context, req *transport.CopyKeyRequest) (*transport.CopyKeyResponse, error)
	WrapKeyByID(ctx context.Context, req *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error)
	UnwrapKeyByID(ctx context.Context, req *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error)
}

// softwareService is a service with one real software backend.
func softwareService(t *testing.T) *xkms.XKMSService {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	b, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{softwareName: b},
		DefaultBackend: softwareName,
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	return svc
}

// statusWriter records the HTTP status a handler answers with.
type statusWriter struct {
	http.ResponseWriter
	last *atomic.Int64
}

func (w statusWriter) WriteHeader(code int) {
	w.last.Store(int64(code))
	w.ResponseWriter.WriteHeader(code)
}

// recordStatus serves h and keeps the last status it wrote in last.
func recordStatus(h http.Handler, last *atomic.Int64) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(statusWriter{ResponseWriter: w, last: last}, r)
	})
}

// requireConflictStatus checks that a call failed with 409.
func requireConflictStatus(last *atomic.Int64) func(t *testing.T, err error) {
	return func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		assert.Equal(t, int64(http.StatusConflict), last.Load())
	}
}

// requireAlreadyExists checks that a call failed with gRPC AlreadyExists.
func requireAlreadyExists(t *testing.T, err error) {
	t.Helper()
	require.Error(t, err)
	assert.Equal(t, codes.AlreadyExists, status.Code(err), "%v", err)
}

// serveGRPC serves the keystore service on network and address.
func serveGRPC(t *testing.T, svc *xkms.XKMSService, network, address string) string {
	t.Helper()
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, grpcapi.NewService(nil, nil, svc))
	lis, err := net.Listen(network, address)
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// serveMCP serves the MCP tools as xkmsd does: the module's own, and one
// derived from each KeystoreService RPC.
func serveMCP(t *testing.T, svc *xkms.XKMSService) string {
	t.Helper()
	backend, err := mcpapi.NewServer(&mcpapi.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	m, err := apimodule.NewModule(func() *xkms.XKMSService { return svc },
		apimodule.WithMCPServer(func() *mcpapi.Server { return backend }))
	require.NoError(t, err)
	srv := mcpserver.NewMCPServer("xkms-key-name-test", "0.0.0", mcpserver.WithToolCapabilities(true))
	m.RegisterMCP(srv)
	derivedmcp.Register(srv, m.RegisterGRPC,
		grpcapi.TenantUnaryInterceptor(nil, slog.New(slog.NewTextHandler(io.Discard, nil))))
	web := httptest.NewServer(mcpserver.NewStreamableHTTPServer(srv, mcpserver.WithEndpointPath("/mcp")))
	t.Cleanup(web.Close)
	return web.Listener.Addr().String()
}

// serveQUIC serves h over HTTP/3 and returns its address and the client's
// TLS configuration.
func serveQUIC(t *testing.T, h http.Handler) (string, *tls.Config) {
	t.Helper()
	// httptest's certificate is valid for 127.0.0.1.
	web := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(web.Close)
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	srv := &http3.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: web.TLS.Certificates},
		Handler:   h,
	}
	go func() { _ = srv.Serve(conn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = conn.Close()
	})
	return conn.LocalAddr().String(), &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
}

// TestKeyNameTaken_IsAlreadyExistsOnEveryTransport proves that generating,
// importing, copying or unwrapping to a name in use, under another algorithm,
// answers 409 or AlreadyExists on every transport (go-xkms#1927).
func TestKeyNameTaken_IsAlreadyExistsOnEveryTransport(t *testing.T) {
	type client struct {
		keyCreator
		requireTaken func(t *testing.T, err error)
	}
	config := func(address string) *transport.Config {
		cfg := transport.DefaultConfig()
		cfg.Address = address
		return cfg
	}
	transports := map[string]func(t *testing.T, svc *xkms.XKMSService) client{
		"rest": func(t *testing.T, svc *xkms.XKMSService) client {
			last := new(atomic.Int64)
			web := httptest.NewServer(recordStatus(newRESTServer(t, svc), last))
			t.Cleanup(web.Close)
			c, err := resttransport.NewWithConfig(config(web.URL))
			require.NoError(t, err)
			return client{c, requireConflictStatus(last)}
		},
		"quic": func(t *testing.T, svc *xkms.XKMSService) client {
			last := new(atomic.Int64)
			address, tlsConfig := serveQUIC(t, recordStatus(newRESTServer(t, svc), last))
			cfg := config(address)
			cfg.TLSEnabled, cfg.TLSConfig = true, tlsConfig
			c, err := quictransport.NewWithConfig(cfg)
			require.NoError(t, err)
			return client{c, requireConflictStatus(last)}
		},
		"grpc": func(t *testing.T, svc *xkms.XKMSService) client {
			c, err := grpctransport.NewWithConfig(config(serveGRPC(t, svc, "tcp", "127.0.0.1:0")))
			require.NoError(t, err)
			return client{c, requireAlreadyExists}
		},
		"unix": func(t *testing.T, svc *xkms.XKMSService) client {
			c, err := unixtransport.NewWithConfig(config(serveGRPC(t, svc, "unix", filepath.Join(t.TempDir(), "xkms.sock"))))
			require.NoError(t, err)
			return client{c, requireAlreadyExists}
		},
		"mcp": func(t *testing.T, svc *xkms.XKMSService) client {
			c, err := mcptransport.NewWithConfig(config(serveMCP(t, svc)))
			require.NoError(t, err)
			return client{c, func(t *testing.T, err error) {
				t.Helper()
				var rpcErr *mcptransport.RPCError
				require.ErrorAs(t, err, &rpcErr)
				assert.Equal(t, qrdbsdk.MCPCodeAlreadyExists, rpcErr.WireCode)
			}}
		},
	}
	const taken = "taken"
	aes := func(name string) *transport.GenerateKeyRequest {
		return &transport.GenerateKeyRequest{
			Backend: softwareName, KeyID: name, KeyType: "symmetric", Algorithm: "aes-256-gcm", Exportable: true,
		}
	}
	for name, connect := range transports {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			c := connect(t, softwareService(t))
			require.NoError(t, c.Connect(ctx))
			t.Cleanup(func() { _ = c.Close() })

			_, err := c.GenerateKey(ctx, &transport.GenerateKeyRequest{
				Backend: softwareName, KeyID: taken, KeyType: "signing", Algorithm: "ecdsa", Curve: "P-256",
			})
			require.NoError(t, err)
			_, err = c.GenerateKey(ctx, aes("source"))
			require.NoError(t, err)

			_, err = c.GenerateKey(ctx, aes(taken))
			c.requireTaken(t, err)

			_, err = c.CopyKey(ctx, &transport.CopyKeyRequest{
				SourceBackend: softwareName, SourceKeyID: "source", DestBackend: softwareName, DestKeyID: taken,
				Algorithm: "RSAES_OAEP_SHA_256",
			})
			c.requireTaken(t, err)

			params, err := c.GetImportParameters(ctx, &transport.GetImportParametersRequest{
				Backend: softwareName, KeyID: taken, Algorithm: "RSAES_OAEP_SHA_256", KeyType: "aes", KeySize: 256,
			})
			require.NoError(t, err)
			wrapped, err := c.WrapKey(ctx, &transport.WrapKeyRequest{
				Backend: softwareName, KeyMaterial: make([]byte, 32), Algorithm: params.Algorithm,
				WrappingPublicKey: params.WrappingPublicKey, ImportToken: params.ImportToken, KeySpec: params.KeySpec,
			})
			require.NoError(t, err)
			_, err = c.ImportKey(ctx, &transport.ImportKeyRequest{
				Backend: softwareName, KeyID: taken, KeyType: "aes", AESKeySize: 256,
				WrappedKeyMaterial: wrapped.WrappedKeyMaterial, Algorithm: wrapped.Algorithm, ImportToken: params.ImportToken,
			})
			c.requireTaken(t, err)

			blob, err := c.WrapKeyByID(ctx, &transport.WrapKeyByIDRequest{
				WrappingKeyID: "source", WrappingKeyBackend: softwareName, TargetKeyMaterial: make([]byte, 32),
				Algorithm: string(types.WrapAESKW),
			})
			require.NoError(t, err)
			_, err = c.UnwrapKeyByID(ctx, &transport.UnwrapKeyByIDRequest{
				WrappedKey: blob.WrappedKey, UnwrappingKeyID: "source", UnwrappingKeyBackend: softwareName,
				Algorithm: string(types.WrapAESKW), TargetKeyID: taken, TargetKeyBackend: softwareName,
				TargetKeyType: "aes", TargetKeySize: 256,
			})
			c.requireTaken(t, err)
		})
	}
}
