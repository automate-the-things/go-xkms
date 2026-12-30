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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/jeremyhahn/go-xkms/internal/testtmp"
	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	mcptransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/mcp"
	quictransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	unixtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/unix"
	unixapi "github.com/jeremyhahn/go-xkms/pkg/api/unix"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestMain keeps t.TempDir() short so the unix socket path fits in sun_path
// on runners with a deep TMPDIR.
func TestMain(m *testing.M) { os.Exit(testtmp.Short(m.Run)) }

const (
	deriveDefaultBackend = "primary"
	deriveKeyBackend     = "secondary"
	deriveBaseKeyID      = "derive-base"
)

// deriveKeyFunc issues one DeriveKey over a transport.
type deriveKeyFunc func(context.Context, *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error)

// setupDeriveService initialises one service over two software backends. The
// stored base key exists only in the one that is not the default, so a
// transport that lost the request's backend cannot find it.
//
// The key is at version 2 with version 1 still enabled, so a transport that
// lost the request's key version derives from the wrong one.
func setupDeriveService(t *testing.T) *xkms.XKMSService {
	t.Helper()

	xkms.Reset()
	t.Cleanup(xkms.Reset)

	backends := make(map[string]xkms.Backend, 2)
	for _, name := range []string{deriveDefaultBackend, deriveKeyBackend} {
		provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
		require.NoError(t, err)
		backends[name], err = xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
		require.NoError(t, err)
	}
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       backends,
		DefaultBackend: deriveDefaultBackend,
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetKeyVersionStore(versions)

	_, err = svc.GenerateKey(grpcCallerCtx(t), &transport.GenerateKeyRequest{
		KeyID: deriveBaseKeyID, Backend: deriveKeyBackend, KeyType: "Symmetric", Algorithm: "Symmetric", KeySize: 256, Exportable: true,
	})
	require.NoError(t, err)
	rotated, err := svc.RotateKey(grpcCallerCtx(t), &transport.RotateKeyRequest{Backend: deriveKeyBackend, KeyID: deriveBaseKeyID})
	require.NoError(t, err)
	require.EqualValues(t, 2, rotated.KeyVersion)
	return svc
}

// connected connects tr for the test's lifetime.
func connected[T interface {
	Connect(context.Context) error
	Close() error
}](t *testing.T, tr T, err error) T {
	t.Helper()
	require.NoError(t, err)
	t.Cleanup(func() { _ = tr.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	require.NoError(t, tr.Connect(ctx))
	return tr
}

// awaitSocket waits until the unix socket at path accepts a connection. It
// returns the server's own error when started, which carries the result of the
// server's Start, reports one first.
func awaitSocket(path string, started <-chan error) error {
	deadline := time.NewTimer(10 * time.Second)
	defer deadline.Stop()
	poll := time.NewTicker(10 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case err := <-started:
			if err == nil {
				err = net.ErrClosed
			}
			return err
		case <-deadline.C:
			return context.DeadlineExceeded
		case <-poll.C:
			if probe, err := net.Dial("unix", path); err == nil {
				return probe.Close()
			}
		}
	}
}

// callerInterceptor runs every call as grpcCallerCtx's identity, as the
// identity interceptor of a whole server would: the bare gRPC and MCP servers
// of these tests have none.
func callerInterceptor(t *testing.T) grpc.UnaryServerInterceptor {
	t.Helper()
	identity := auth.GetIdentity(grpcCallerCtx(t))
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		return handler(auth.WithIdentity(ctx, identity), req)
	}
}

// deriveKeyTransports serves svc on every transport and returns the DeriveKey
// of each one's client. The MCP client calls the tool derived from the
// KeystoreService RPC, over streamable HTTP.
func deriveKeyTransports(t *testing.T, svc *xkms.XKMSService) map[string]deriveKeyFunc {
	t.Helper()
	handler := newRESTServer(t, svc)

	// REST over TCP.
	restServer := httptest.NewServer(handler)
	t.Cleanup(restServer.Close)
	restCfg := transport.DefaultConfig()
	restCfg.Address = restServer.Listener.Addr().String()
	restCfg.TLSEnabled = false
	restClient, err := resttransport.NewWithConfig(restCfg)
	restClient = connected(t, restClient, err)

	// The same handler over HTTP/3, with httptest's loopback certificate.
	tlsServer := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(tlsServer.Close)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	h3 := &http3.Server{
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13, Certificates: tlsServer.TLS.Certificates},
		Handler:   handler,
	}
	go func() { _ = h3.Serve(udp) }()
	t.Cleanup(func() {
		_ = h3.Close()
		_ = udp.Close()
	})
	roots := x509.NewCertPool()
	roots.AddCert(tlsServer.Certificate())
	quicCfg := transport.DefaultConfig()
	quicCfg.Address = udp.LocalAddr().String()
	quicCfg.TLSEnabled = true
	quicCfg.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS13, RootCAs: roots}
	quicClient, err := quictransport.NewWithConfig(quicCfg)
	quicClient = connected(t, quicClient, err)

	// gRPC over TCP.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	asCaller := callerInterceptor(t)
	grpcServer := grpc.NewServer(grpc.UnaryInterceptor(asCaller))
	pb.RegisterKeystoreServiceServer(grpcServer, grpcapi.NewService(nil, nil, svc))
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	grpcClient := grpctransport.NewWithClient(transport.DefaultConfig(), pb.NewKeystoreServiceClient(conn))

	// The Unix socket.
	socket := filepath.Join(t.TempDir(), "x.sock")
	unixServer, err := unixapi.NewGRPCServer(&unixapi.GRPCConfig{SocketPath: socket, XKMSService: svc})
	require.NoError(t, err)
	started := make(chan error, 1)
	go func() { started <- unixServer.Start() }()
	t.Cleanup(func() { _ = unixServer.Stop(context.Background()) })
	require.NoError(t, awaitSocket(socket, started), "the unix socket must be served")
	unixCfg := transport.DefaultConfig()
	unixCfg.Address = socket
	unixClient, err := unixtransport.NewWithConfig(unixCfg)
	unixClient = connected(t, unixClient, err)

	// Embedded.
	embeddedClient, err := embedded.NewWithService(svc)
	embeddedClient = connected(t, embeddedClient, err)

	// MCP. The client's Connect reads xkms_health; the derived tools carry the
	// rest of the service.
	toolServer := mcpserver.NewMCPServer("xkms-parity-test", "1.0.0")
	toolServer.AddTool(mcpgo.Tool{Name: "xkms_health"}, func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText(`{"status":"ok","version":"1.0.0"}`), nil
	})
	derivedmcp.Register(toolServer, func(r grpc.ServiceRegistrar) {
		pb.RegisterKeystoreServiceServer(r, grpcapi.NewService(nil, nil, svc))
	}, asCaller)
	require.Contains(t, toolServer.ListTools(), "xkms_v1_KeystoreService_DeriveKey")
	mcpHTTP := httptest.NewServer(mcpserver.NewStreamableHTTPServer(toolServer, mcpserver.WithEndpointPath("/mcp")))
	t.Cleanup(mcpHTTP.Close)
	mcpCfg := transport.DefaultConfig()
	mcpCfg.Address = mcpHTTP.URL
	mcpCfg.TLSEnabled = false
	mcpClient, err := mcptransport.NewWithConfig(mcpCfg)
	mcpClient = connected(t, mcpClient, err)

	return map[string]deriveKeyFunc{
		"rest":     restClient.DeriveKey,
		"quic":     quicClient.DeriveKey,
		"grpc":     grpcClient.DeriveKey,
		"unix":     unixClient.DeriveKey,
		"mcp":      mcpClient.DeriveKey,
		"embedded": embeddedClient.DeriveKey,
	}
}

// TestDeriveKey_EveryTransportAgrees derives from the same parameters over
// every transport of one service and requires the service's own answer from
// each: from caller-supplied key material with each family of KDF inputs, and
// from the superseded version of a stored key of a backend that is not the
// default.
func TestDeriveKey_EveryTransportAgrees(t *testing.T) {
	svc := setupDeriveService(t)
	transports := deriveKeyTransports(t, svc)

	ikm := []byte("test-input-key-material-32bytes!")
	cases := map[string]*transport.DeriveKeyRequest{
		"hkdf": {
			Backend: deriveDefaultBackend, Algorithm: "HKDF", InputKeyMaterial: ikm,
			Salt: []byte("kdf-salt-0123456"), Info: []byte("kdf-info"), Hash: "SHA-384", KeyLength: 48,
		},
		"sp800-108 counter": {
			Backend: deriveDefaultBackend, Algorithm: "SP800-108-COUNTER", InputKeyMaterial: ikm,
			Label: []byte("label"), Context: []byte("context"), Hash: "SHA-256", KeyLength: 32,
		},
		"sp800-108 feedback": {
			Backend: deriveDefaultBackend, Algorithm: "SP800-108-FEEDBACK", InputKeyMaterial: ikm,
			Salt: []byte("kdf-salt-0123456"), Label: []byte("label"), Context: []byte("context"),
			Hash: "SHA-512", KeyLength: 64,
		},
		"stored key": {
			Backend: deriveKeyBackend, KeyID: deriveBaseKeyID, Algorithm: "HKDF",
			Info: []byte("kdf-info"), Hash: "SHA-256", KeyLength: 32, KeyVersion: 1,
		},
	}

	// The version the stored-key case names must matter to its answer.
	current := *cases["stored key"]
	current.KeyVersion = 0
	fromCurrent, err := svc.DeriveKey(grpcCallerCtx(t), &current)
	require.NoError(t, err)
	fromFirst, err := svc.DeriveKey(grpcCallerCtx(t), cases["stored key"])
	require.NoError(t, err)
	require.NotEqual(t, fromCurrent.DerivedKey, fromFirst.DerivedKey)

	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			want, err := svc.DeriveKey(grpcCallerCtx(t), req)
			require.NoError(t, err)
			require.Len(t, want.DerivedKey, req.KeyLength)

			for transportName, derive := range transports {
				t.Run(transportName, func(t *testing.T) {
					got, err := derive(grpcCallerCtx(t), req)
					require.NoError(t, err)
					assert.Equal(t, want, got)
				})
			}
		})
	}
}

// TestDeriveKey_RawKeyMaterialNeedsAnIdentity proves a derivation from the
// caller's own key material, which names no stored key, is refused all the same
// when the context carries no identity (go-xkms#2664).
func TestDeriveKey_RawKeyMaterialNeedsAnIdentity(t *testing.T) {
	svc := setupDeriveService(t)
	embeddedClient, err := embedded.NewWithService(svc)
	embeddedClient = connected(t, embeddedClient, err)

	req := &transport.DeriveKeyRequest{
		Backend: deriveDefaultBackend, Algorithm: "HKDF", InputKeyMaterial: []byte("test-input-key-material-32bytes!"),
		Salt: []byte("kdf-salt-0123456"), Info: []byte("kdf-info"), Hash: "SHA-256", KeyLength: 32,
	}
	for name, derive := range map[string]deriveKeyFunc{
		"service":  svc.DeriveKey,
		"embedded": embeddedClient.DeriveKey,
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := derive(grpcCallerCtx(t), req)
			require.NoError(t, err, "the same request with an identity is served")
			require.Len(t, resp.DerivedKey, 32)

			resp, err = derive(context.Background(), req)
			require.ErrorIs(t, err, auth.ErrUnauthenticated)
			assert.Nil(t, resp)
		})
	}
}

// TestAwaitSocket_ReportsStartError proves a server that cannot start is
// reported with its own error and not as a readiness timeout.
func TestAwaitSocket_ReportsStartError(t *testing.T) {
	socket := filepath.Join(t.TempDir(), strings.Repeat("x", 200))
	server, err := unixapi.NewGRPCServer(&unixapi.GRPCConfig{SocketPath: socket, XKMSService: setupDeriveService(t)})
	require.NoError(t, err)
	started := make(chan error, 1)
	go func() { started <- server.Start() }()
	require.ErrorContains(t, awaitSocket(socket, started), "failed to create Unix socket listener")
}
