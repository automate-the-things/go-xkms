package keyops_parity_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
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
	"google.golang.org/protobuf/types/known/timestamppb"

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

// isRevokedTool is the derived MCP tool of IsRevoked.
const isRevokedTool = "xkms_v1_KeystoreService_IsRevoked"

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

	grpcServer := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(grpcServer, keystore())

	// The Unix socket.
	socket := filepath.Join(t.TempDir(), "x.sock")
	unixServer, err := unixapi.NewGRPCServer(&unixapi.GRPCConfig{SocketPath: socket, XKMSService: svc, CA: svc})
	require.NoError(t, err)
	started := make(chan error, 1)
	go func() { started <- unixServer.Start() }()
	t.Cleanup(func() { _ = unixServer.Stop(context.Background()) })
	require.NoError(t, awaitSocket(socket, started), "the unix socket must be served")
	// Embedded.
	embeddedClient, err := embedded.NewWithService(svc)
	embeddedClient = connected(t, embeddedClient, err)

	// The derived MCP tools.
	toolServer := mcpserver.NewMCPServer("xkms-parity-test", "1.0.0")
	derivedmcp.Register(toolServer, func(r grpc.ServiceRegistrar) {
		pb.RegisterKeystoreServiceServer(r, keystore())
	})
	require.Contains(t, toolServer.ListTools(), isRevokedTool)

	return map[string]isRevokedFunc{
		"rest":     isRevokedOverREST(t, handler),
		"quic":     isRevokedOverQUIC(t, handler),
		"grpc":     isRevokedOverGRPC(t, grpcServer),
		"unix":     isRevokedOverUnix(t, socket),
		"mcp":      isRevokedOverMCP(t, toolServer),
		"embedded": embeddedClient.IsRevoked,
	}
}

// isRevokedOverREST serves handler over TCP.
func isRevokedOverREST(t *testing.T, handler http.Handler) isRevokedFunc {
	t.Helper()
	restServer := httptest.NewServer(handler)
	t.Cleanup(restServer.Close)
	restCfg := transport.DefaultConfig()
	restCfg.Address = restServer.Listener.Addr().String()
	restCfg.TLSEnabled = false
	restClient, err := resttransport.NewWithConfig(restCfg)
	restClient = connected(t, restClient, err)

	return restClient.IsRevoked
}

// isRevokedOverQUIC serves handler over HTTP/3, with httptest's loopback
// certificate.
func isRevokedOverQUIC(t *testing.T, handler http.Handler) isRevokedFunc {
	t.Helper()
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

	return quicClient.IsRevoked
}

// isRevokedOverGRPC serves grpcServer over TCP.
func isRevokedOverGRPC(t *testing.T, grpcServer *grpc.Server) isRevokedFunc {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go func() { _ = grpcServer.Serve(listener) }()
	t.Cleanup(grpcServer.Stop)
	conn, err := grpc.NewClient(listener.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	grpcClient := grpctransport.NewWithClient(transport.DefaultConfig(), pb.NewKeystoreServiceClient(conn))

	return grpcClient.IsRevoked
}

// isRevokedOverUnix connects to the server on the Unix socket at path.
func isRevokedOverUnix(t *testing.T, path string) isRevokedFunc {
	t.Helper()
	unixCfg := transport.DefaultConfig()
	unixCfg.Address = path
	unixClient, err := unixtransport.NewWithConfig(unixCfg)
	unixClient = connected(t, unixClient, err)

	return unixClient.IsRevoked
}

// isRevokedOverMCP serves toolServer over HTTP, with the xkms_health tool that
// the client's Connect reads.
func isRevokedOverMCP(t *testing.T, toolServer *mcpserver.MCPServer) isRevokedFunc {
	t.Helper()
	toolServer.AddTool(mcpgo.Tool{Name: "xkms_health"}, func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText(`{"status":"ok","version":"1.0.0"}`), nil
	})
	mcpHTTP := httptest.NewServer(mcpserver.NewStreamableHTTPServer(toolServer, mcpserver.WithEndpointPath("/mcp")))
	t.Cleanup(mcpHTTP.Close)
	mcpCfg := transport.DefaultConfig()
	mcpCfg.Address = mcpHTTP.URL
	mcpCfg.TLSEnabled = false
	mcpClient, err := mcptransport.NewWithConfig(mcpCfg)
	mcpClient = connected(t, mcpClient, err)

	return mcpClient.IsRevoked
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
			ctx := context.Background()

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

// TestIsRevoked_RefusesAnEmptyAnswer: a reply that does not say whether the
// certificate is revoked is an error over every transport that can tell it
// from "not revoked", and one that says so is still an answer.
func TestIsRevoked_RefusesAnEmptyAnswer(t *testing.T) {
	const answer = `{"revoked":false,"message":"certificate is not revoked"}`
	requireRefused := func(t *testing.T, isRevoked isRevokedFunc, body string) {
		t.Helper()
		got, err := isRevoked(context.Background(), &transport.IsRevokedRequest{SerialNumber: revokedSerial})
		if body == answer {
			require.NoError(t, err)
			assert.False(t, got.Revoked)
			assert.Equal(t, "certificate is not revoked", got.Message)
			return
		}
		require.Error(t, err, "an empty reply must never read as \"not revoked\"")
		assert.Nil(t, got)
	}

	for name, body := range map[string]string{
		"null":         `null`,
		"empty object": `{}`,
		"message only": `{"message":"certificate is not revoked"}`,
		"revoked null": `{"revoked":null}`,
		"empty body":   ``,
		"answer":       answer,
	} {
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, `{"status":"healthy"}`)
		})
		mux.HandleFunc("/api/v1/ca/revoked/", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, body)
		})
		t.Run("rest "+name, func(t *testing.T) { requireRefused(t, isRevokedOverREST(t, mux), body) })
		t.Run("quic "+name, func(t *testing.T) { requireRefused(t, isRevokedOverQUIC(t, mux), body) })
	}

	for name, content := range map[string][]mcpgo.Content{
		"no content": {},
		"empty text": {mcpgo.NewTextContent("")},
		"null":       {mcpgo.NewTextContent("null")},
		"answer":     {mcpgo.NewTextContent(answer)},
	} {
		t.Run("mcp "+name, func(t *testing.T) {
			toolServer := mcpserver.NewMCPServer("xkms-parity-test", "1.0.0")
			toolServer.AddTool(mcpgo.Tool{Name: isRevokedTool}, func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				return &mcpgo.CallToolResult{Content: content}, nil
			})
			body := name
			if name == "answer" {
				body = answer
			}
			requireRefused(t, isRevokedOverMCP(t, toolServer), body)
		})
	}
}

// timestampKeystore answers every IsRevoked with a revocation at revokedAt.
type timestampKeystore struct {
	pb.UnimplementedKeystoreServiceServer
	revokedAt *timestamppb.Timestamp
}

func (k timestampKeystore) Health(context.Context, *pb.HealthRequest) (*pb.HealthResponse, error) {
	return &pb.HealthResponse{Status: "healthy"}, nil
}

func (k timestampKeystore) IsRevoked(context.Context, *pb.IsRevokedRequest) (*pb.IsRevokedResponse, error) {
	return &pb.IsRevokedResponse{Revoked: true, RevokedAt: k.revokedAt}, nil
}

// TestIsRevoked_RefusesAnInvalidTimestamp: a protobuf timestamp out of its
// range is an error, not another time.
func TestIsRevoked_RefusesAnInvalidTimestamp(t *testing.T) {
	seconds := time.Date(2026, time.March, 4, 5, 6, 7, 0, time.UTC).Unix()
	for name, tt := range map[string]struct {
		revokedAt *timestamppb.Timestamp
		valid     bool
	}{
		"nanoseconds above the range": {revokedAt: &timestamppb.Timestamp{Seconds: seconds, Nanos: 1_000_000_000}},
		"negative nanoseconds":        {revokedAt: &timestamppb.Timestamp{Seconds: seconds, Nanos: -1}},
		"last nanosecond":             {revokedAt: &timestamppb.Timestamp{Seconds: seconds, Nanos: 999_999_999}, valid: true},
	} {
		server := func() *grpc.Server {
			s := grpc.NewServer()
			pb.RegisterKeystoreServiceServer(s, timestampKeystore{revokedAt: tt.revokedAt})
			return s
		}
		check := func(t *testing.T, isRevoked isRevokedFunc) {
			t.Helper()
			got, err := isRevoked(context.Background(), &transport.IsRevokedRequest{SerialNumber: revokedSerial})
			if tt.valid {
				require.NoError(t, err)
				require.NotNil(t, got.RevokedAt)
				assert.True(t, tt.revokedAt.AsTime().Equal(*got.RevokedAt))
				return
			}
			require.Error(t, err)
			assert.Nil(t, got)
		}
		t.Run("grpc "+name, func(t *testing.T) { check(t, isRevokedOverGRPC(t, server())) })
		t.Run("unix "+name, func(t *testing.T) {
			socket := filepath.Join(t.TempDir(), "x.sock")
			listener, err := net.Listen("unix", socket)
			require.NoError(t, err)
			unixServer := server()
			go func() { _ = unixServer.Serve(listener) }()
			t.Cleanup(unixServer.Stop)
			check(t, isRevokedOverUnix(t, socket))
		})
	}
}
