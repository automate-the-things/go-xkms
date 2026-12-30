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

package transport_test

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
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/local"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	restapi "github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport/embedded"
	grpctransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/grpc"
	mcptransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/mcp"
	quictransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/quic"
	resttransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/rest"
	unixtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/unix"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity/svidtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// csrSigner is the part of a client this test calls.
type csrSigner interface {
	Connect(ctx context.Context) error
	Close() error
	SignCSR(ctx context.Context, req *transport.SignCSRRequest) (*transport.SignCSRResponse, error)
}

// tenantAuthenticator authenticates every HTTP request as identity.
type tenantAuthenticator struct {
	*auth.NoOpAuthenticator
	identity *auth.Identity
}

func (a tenantAuthenticator) AuthenticateHTTP(*http.Request) (*auth.Identity, error) {
	return a.identity, nil
}

func (tenantAuthenticator) Name() string { return "tenant" }

// serveService serves svc to callers of identity on every listener and returns
// a connected client of each.
func serveService(t *testing.T, svc *xkms.XKMSService, identity *auth.Identity) map[string]csrSigner {
	t.Helper()
	backends := make(map[string]xkms.Backend)
	for _, name := range svc.BackendNames() {
		b, err := svc.LookupBackend(name)
		require.NoError(t, err)
		backends[name] = b
	}
	restServer, err := restapi.NewServer(&restapi.Config{
		Authenticator: tenantAuthenticator{NoOpAuthenticator: auth.NewNoOpAuthenticator(), identity: identity},
		Backends:      backends,
		XKMSService:   svc,
		CA:            svc,
	})
	require.NoError(t, err)
	restListener := httptest.NewServer(restServer.Handler())
	t.Cleanup(restListener.Close)

	serverTLS, clientTLS := loopbackTLS(t)
	udp, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	quicListener := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(serverTLS), Handler: restServer.Handler()}
	go func() { _ = quicListener.Serve(udp) }()
	t.Cleanup(func() {
		assert.NoError(t, quicListener.Close())
		assert.NoError(t, udp.Close())
	})

	identify := func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(auth.WithIdentity(ctx, identity), req)
	}
	grpcService := grpcapi.NewService(nil, nil, svc)
	grpcService.SetCA(svc)
	serveGRPC := func(network, address string) string {
		listener, err := net.Listen(network, address)
		require.NoError(t, err)
		server := grpc.NewServer(grpc.Creds(local.NewCredentials()), grpc.UnaryInterceptor(identify))
		pb.RegisterKeystoreServiceServer(server, grpcService)
		go func() { _ = server.Serve(listener) }()
		t.Cleanup(server.Stop)
		return listener.Addr().String()
	}

	mcpBackend, err := xkmsmcp.NewServer(&xkmsmcp.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	module, err := apimodule.NewModule(func() *xkms.XKMSService { return svc },
		apimodule.WithMCPServer(func() *xkmsmcp.Server { return mcpBackend }))
	require.NoError(t, err)
	mcpServer := mcpserver.NewMCPServer("sign-csr", "0.0.0", mcpserver.WithToolCapabilities(true))
	module.RegisterMCP(mcpServer)
	derivedmcp.Register(mcpServer, func(r grpc.ServiceRegistrar) { pb.RegisterKeystoreServiceServer(r, grpcService) }, identify)
	mcpListener := httptest.NewServer(mcpserver.NewStreamableHTTPServer(mcpServer, mcpserver.WithEndpointPath("/mcp")))
	t.Cleanup(mcpListener.Close)

	clients := make(map[string]csrSigner)
	add := func(name string, client csrSigner, err error) {
		require.NoError(t, err, name)
		require.NoError(t, client.Connect(context.Background()), name)
		t.Cleanup(func() { assert.NoError(t, client.Close(), name) })
		clients[name] = client
	}
	embeddedClient, err := embedded.New(svc)
	add("embedded", embeddedClient, err)
	restClient, err := resttransport.New(transport.WithAddress(restListener.URL))
	add("rest", restClient, err)
	quicClient, err := quictransport.New(transport.WithAddress(udp.LocalAddr().String()), transport.WithTLSConfig(clientTLS))
	add("quic", quicClient, err)
	grpcClient, err := grpctransport.New(transport.WithAddress(serveGRPC("tcp", "127.0.0.1:0")))
	add("grpc", grpcClient, err)
	unixClient, err := unixtransport.New(transport.WithAddress(serveGRPC("unix", filepath.Join(t.TempDir(), "x.sock"))))
	add("unix", unixClient, err)
	mcpClient, err := mcptransport.New(transport.WithAddress(strings.TrimPrefix(mcpListener.URL, "http://")))
	add("mcp", mcpClient, err)
	return clients
}

// loopbackTLS is the TLS configuration of a server on 127.0.0.1 and of a
// client that trusts it.
func loopbackTLS(t *testing.T) (server, client *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "loopback"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}, &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    roots,
	}
}

// A service certificate is asked for, issued by the tenant's CA and refused
// alike on every transport.
func TestSignCSR_ServiceOnEveryTransport(t *testing.T) {
	a := svidtest.New(t)
	tenant, issuer := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	bare := a.Tenant(t, "tenant-b")
	request := func(tenant string, seconds int64, days int) *transport.SignCSRRequest {
		csr, _ := svidtest.CSR(t, pkix.Name{CommonName: "payments"}, nil)
		return &transport.SignCSRRequest{
			CSRPEM: csr, TenantID: tenant, SPIFFEKind: spiffe.KindService,
			ValiditySeconds: seconds, ValidityDays: days,
		}
	}
	callers := func(tenant string) (context.Context, map[string]csrSigner) {
		identity := &auth.Identity{Subject: "deployer", TenantID: tenant}
		return auth.WithIdentity(context.Background(), identity), serveService(t, a.Service, identity)
	}

	ctx, clients := callers(tenant)
	for name, client := range clients {
		t.Run(name, func(t *testing.T) {
			before := time.Now()
			resp, err := client.SignCSR(ctx, request(tenant, 600, 0))
			require.NoError(t, err)
			cert := svidtest.Certificates(t, resp.CertificatePEM)[0]
			require.NoError(t, cert.CheckSignatureFrom(issuer))
			assert.WithinDuration(t, before.Add(10*time.Minute), cert.NotAfter, 30*time.Second)
			require.Len(t, cert.URIs, 1)
			assert.Equal(t, "spiffe://"+tenant+"/svc/payments", cert.URIs[0].String())
			chain := svidtest.Certificates(t, resp.ChainPEM)
			require.Len(t, chain, 2)
			assert.Equal(t, issuer.Raw, chain[0].Raw)

			_, err = client.SignCSR(ctx, request(tenant, 0, 1))
			require.ErrorContains(t, err, xkms.ErrServiceValidityDays.Error())
			_, err = client.SignCSR(ctx, request(tenant, 86401, 0))
			require.ErrorContains(t, err, "86401 seconds")
		})
	}

	ctx, clients = callers(bare)
	for name, client := range clients {
		t.Run(name+" without a CA", func(t *testing.T) {
			resp, err := client.SignCSR(ctx, request(bare, 0, 0))
			require.ErrorContains(t, err, "requires a tenant with its own signing CA")
			assert.Nil(t, resp)
		})
	}
}
