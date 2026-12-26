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
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	mcpapi "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	quictransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	unixtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/unix"
	unixapi "github.com/jeremyhahn/go-xkms/pkg/api/unix"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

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

	_, err = svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		KeyID: deriveBaseKeyID, Backend: deriveKeyBackend, KeyType: "Symmetric", Algorithm: "Symmetric", KeySize: 256, Exportable: true,
	})
	require.NoError(t, err)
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

// deriveKeyTransports serves svc on every transport and returns the DeriveKey
// of each one's client. MCP has no listener of its own, so its call goes
// through the JSON-RPC dispatcher with JSON parameters and a JSON result.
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
	grpcServer := grpc.NewServer()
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
	go func() { _ = unixServer.Start() }()
	t.Cleanup(func() { _ = unixServer.Stop(context.Background()) })
	require.Eventually(t, func() bool {
		probe, dialErr := net.Dial("unix", socket)
		if dialErr != nil {
			return false
		}
		return probe.Close() == nil
	}, 10*time.Second, 10*time.Millisecond, "the unix socket must be served")
	unixCfg := transport.DefaultConfig()
	unixCfg.Address = socket
	unixClient, err := unixtransport.NewWithConfig(unixCfg)
	unixClient = connected(t, unixClient, err)

	// Embedded.
	embeddedClient, err := embedded.NewWithService(svc)
	embeddedClient = connected(t, embeddedClient, err)

	// MCP.
	mcpServer, err := mcpapi.NewServer(&mcpapi.Config{Authenticator: auth.NewNoOpAuthenticator(), XKMSService: svc})
	require.NoError(t, err)
	overMCP := func(ctx context.Context, req *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error) {
		params, err := json.Marshal(req)
		if err != nil {
			return nil, err
		}
		result, err := mcpServer.InvokeMethod(ctx, "xkms.deriveKey", params)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		var resp transport.DeriveKeyResponse
		return &resp, json.Unmarshal(raw, &resp)
	}

	return map[string]deriveKeyFunc{
		"rest":     restClient.DeriveKey,
		"quic":     quicClient.DeriveKey,
		"grpc":     grpcClient.DeriveKey,
		"unix":     unixClient.DeriveKey,
		"mcp":      overMCP,
		"embedded": embeddedClient.DeriveKey,
	}
}

// TestDeriveKey_EveryTransportAgrees derives from the same parameters over
// every transport of one service and requires the service's own answer from
// each: from caller-supplied key material with each family of KDF inputs, and
// from a stored key of a backend that is not the default.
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

	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			want, err := svc.DeriveKey(context.Background(), req)
			require.NoError(t, err)
			require.Len(t, want.DerivedKey, req.KeyLength)

			for transportName, derive := range transports {
				t.Run(transportName, func(t *testing.T) {
					got, err := derive(context.Background(), req)
					require.NoError(t, err)
					assert.Equal(t, want, got)
				})
			}
		})
	}
}
