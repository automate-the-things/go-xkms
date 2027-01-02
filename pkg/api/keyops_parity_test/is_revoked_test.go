package keyops_parity_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	mcptransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/mcp"
	quictransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	unixtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/unix"
	unixapi "github.com/jeremyhahn/go-xkms/pkg/api/unix"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// Serial numbers in the hexadecimal text IsRevoked takes.
const (
	revokedSerial    = "a1b2c3"
	unrevokedSerial  = "d4e5f6"
	unreadableSerial = "badbad"
)

// revocationCA answers RevokedAt from fixed records, and fails for the serial
// whose record its store cannot read. No other method of the CA is reached.
type revocationCA struct {
	provider.CA
	revokedAt time.Time
}

func (c revocationCA) RevokedAt(_ context.Context, cert *x509.Certificate) (time.Time, bool, error) {
	switch cert.SerialNumber.Text(16) {
	case revokedSerial:
		return c.revokedAt, true, nil
	case unrevokedSerial:
		return time.Time{}, false, nil
	default:
		return time.Time{}, false, errors.New("revocation store unreadable")
	}
}

// isRevokedFunc issues one IsRevoked over a transport.
type isRevokedFunc func(context.Context, *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error)

// isRevokedTransports serves svc, with its CA, on every transport and returns
// the IsRevoked of each one's client.
func isRevokedTransports(t *testing.T, svc *xkms.XKMSService) map[string]isRevokedFunc {
	t.Helper()
	keystore := func() *grpcapi.Service {
		s := grpcapi.NewService(nil, nil, svc)
		s.SetCA(svc)
		return s
	}

	backends := make(map[string]xkms.Backend, len(svc.BackendNames()))
	for _, name := range svc.BackendNames() {
		b, err := svc.LookupBackend(name)
		require.NoError(t, err)
		backends[name] = b
	}
	server, err := restapi.NewServer(&restapi.Config{
		Authenticator: auth.NewNoOpAuthenticator(),
		Backends:      backends,
		XKMSService:   svc,
		CA:            svc,
	})
	require.NoError(t, err)
	handler := server.Handler()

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
	pb.RegisterKeystoreServiceServer(grpcServer, keystore())
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	grpcClient := grpctransport.NewWithClient(transport.DefaultConfig(), pb.NewKeystoreServiceClient(conn))

	// The Unix socket.
	socket := filepath.Join(t.TempDir(), "x.sock")
	unixServer, err := unixapi.NewGRPCServer(&unixapi.GRPCConfig{SocketPath: socket, XKMSService: svc, CA: svc})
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
		pb.RegisterKeystoreServiceServer(r, keystore())
	}, asCaller)
	require.Contains(t, toolServer.ListTools(), "xkms_v1_KeystoreService_IsRevoked")
	mcpHTTP := httptest.NewServer(mcpserver.NewStreamableHTTPServer(toolServer, mcpserver.WithEndpointPath("/mcp")))
	t.Cleanup(mcpHTTP.Close)
	mcpCfg := transport.DefaultConfig()
	mcpCfg.Address = mcpHTTP.URL
	mcpCfg.TLSEnabled = false
	mcpClient, err := mcptransport.NewWithConfig(mcpCfg)
	mcpClient = connected(t, mcpClient, err)

	return map[string]isRevokedFunc{
		"rest":     restClient.IsRevoked,
		"quic":     quicClient.IsRevoked,
		"grpc":     grpcClient.IsRevoked,
		"unix":     unixClient.IsRevoked,
		"mcp":      mcpClient.IsRevoked,
		"embedded": embeddedClient.IsRevoked,
	}
}

// TestIsRevoked_CarriesTheTimeOnEveryTransport requires from every transport
// the time the CA recorded for a revoked certificate, no time for one that is
// not revoked, and an error, never "not revoked", when the CA's store cannot
// be read.
func TestIsRevoked_CarriesTheTimeOnEveryTransport(t *testing.T) {
	// The sub-second digits expose a transport that rounds the time.
	revokedAt := time.Date(2026, time.March, 4, 5, 6, 7, 891234567, time.UTC)
	svc := setupDeriveService(t)
	svc.SetCA(revocationCA{revokedAt: revokedAt})

	for name, isRevoked := range isRevokedTransports(t, svc) {
		t.Run(name, func(t *testing.T) {
			ctx := grpcCallerCtx(t)

			got, err := isRevoked(ctx, &transport.IsRevokedRequest{SerialNumber: revokedSerial})
			require.NoError(t, err)
			assert.True(t, got.Revoked)
			require.NotNil(t, got.RevokedAt, "a revocation must carry its time")
			assert.True(t, revokedAt.Equal(*got.RevokedAt), "want %s, got %s", revokedAt, got.RevokedAt)

			got, err = isRevoked(ctx, &transport.IsRevokedRequest{SerialNumber: unrevokedSerial})
			require.NoError(t, err)
			assert.False(t, got.Revoked)
			assert.Nil(t, got.RevokedAt)

			got, err = isRevoked(ctx, &transport.IsRevokedRequest{SerialNumber: unreadableSerial})
			require.Error(t, err, "a store fault must never read as an answer")
			assert.Nil(t, got)
		})
	}
}
