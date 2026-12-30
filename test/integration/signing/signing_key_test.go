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

//go:build integration

package signing

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	grpclib "google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	xkmsgrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/apimodule"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// signingKeyAppKey is the tenant key a repository binding names.
const signingKeyAppKey = "app-release"

// TestSigningKeyCLI_EveryTransport drives the xkmsctl key signing-key verbs
// (sign, set, get, list, resolve, delete) end to end against the signing-key
// service served over REST, gRPC, the unix socket, MCP and QUIC, and verifies each signed CoRIM
// with the public key of the key the repository resolves to.
func TestSigningKeyCLI_EveryTransport(t *testing.T) {
	bin := xkmsctlBinary(t)
	cert, caFile := loopbackCert(t)
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}

	transports := []struct {
		name  string
		serve func(t *testing.T, f *releasesigningtest.Fixture) string
	}{
		{"rest", func(t *testing.T, f *releasesigningtest.Fixture) string {
			srv := httptest.NewUnstartedServer(signingKeyRouter(f))
			srv.TLS = tlsCfg
			srv.StartTLS()
			t.Cleanup(srv.Close)
			return srv.URL
		}},
		{"grpc", func(t *testing.T, f *releasesigningtest.Fixture) string {
			return "grpcs://" + serveSigningKeyGRPC(t, tlsCfg, f, "tcp", "127.0.0.1:0")
		}},
		{"unix", func(t *testing.T, f *releasesigningtest.Fixture) string {
			return "unix://" + serveSigningKeyGRPC(t, tlsCfg, f, "unix", filepath.Join(t.TempDir(), "xkms.sock"))
		}},
		{"mcp", func(t *testing.T, f *releasesigningtest.Fixture) string {
			srv := httptest.NewUnstartedServer(signingKeyMCP(t, f))
			srv.TLS = tlsCfg
			srv.StartTLS()
			t.Cleanup(srv.Close)
			return "mcps://" + srv.Listener.Addr().String()
		}},
		{"quic", func(t *testing.T, f *releasesigningtest.Fixture) string {
			return "quic://" + serveSigningKeyHTTP3(t, tlsCfg, signingKeyRouter(f))
		}},
	}
	for _, tc := range transports {
		t.Run(tc.name, func(t *testing.T) {
			f := signingKeyFixture(t)
			appKey := generateAppKey(t, f)
			server := tc.serve(t, f)
			run := func(args ...string) string {
				t.Helper()
				full := append([]string{"--server", server, "--tls-ca", caFile, "-o", "json", "key", "signing-key"}, args...)
				cmd := exec.Command(bin, full...)
				cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
				out, err := cmd.CombinedOutput()
				require.NoError(t, err, "xkmsctl %s: %s", strings.Join(args, " "), out)
				return string(out)
			}
			repo := releasesigningtest.Repository
			corimFile := filepath.Join(t.TempDir(), "corim.cbor")
			require.NoError(t, os.WriteFile(corimFile, releasesigningtest.UnsignedCoRIM(t), 0o600))

			res := decodeResolution(t, run("resolve", repo))
			assert.True(t, res.Default)
			assert.Equal(t, appraisal.ReleaseSigningKeyID, res.KeyID)
			signAndVerify(t, run, repo, corimFile, f.ReleaseKey)

			bound := decodeJSON[appraisal.SigningKeyBinding](t, run("set", repo, signingKeyAppKey, "--key-backend", "software"))
			assert.Equal(t, signingKeyAppKey, bound.KeyID)

			got := decodeJSON[appraisal.SigningKeyBinding](t, run("get", repo))
			assert.Equal(t, signingKeyAppKey, got.KeyID)
			assert.Equal(t, "software", got.Backend)

			list := decodeJSON[appraisal.ListSigningKeyBindingsResponse](t, run("list"))
			require.Len(t, list.Bindings, 1)
			assert.Equal(t, repo, list.Bindings[0].Repository)

			res = decodeResolution(t, run("resolve", repo))
			assert.False(t, res.Default)
			assert.Equal(t, signingKeyAppKey, res.KeyID)
			signAndVerify(t, run, repo, corimFile, appKey)

			run("delete", repo)
			res = decodeResolution(t, run("resolve", repo))
			assert.True(t, res.Default)
			assert.Equal(t, appraisal.ReleaseSigningKeyID, res.KeyID)
		})
	}
}

// signAndVerify signs the CoRIM through the CLI and verifies the signed
// CoRIM with pub, the public key of the key the repository resolves to.
func signAndVerify(t *testing.T, run func(args ...string) string, repo, corimFile string, pub crypto.PublicKey) {
	t.Helper()
	// The harness asks for JSON: the signed CoRIM is the response's
	// signed_corim field on stdout.
	resp := decodeJSON[appraisal.SignReleaseCoRIMResponse](t, run("sign", repo, corimFile))
	require.NotEmpty(t, resp.SignedCoRIM)
	m, err := refvalue.VerifySigned(resp.SignedCoRIM, refvalue.VerifyOptions{PublicKey: pub})
	require.NoError(t, err, "the signed CoRIM verifies with the resolved key")
	assert.Equal(t, repo, m.Signer)
}

func decodeResolution(t *testing.T, out string) appraisal.SigningKeyResolution {
	t.Helper()
	return decodeJSON[appraisal.SigningKeyResolution](t, out)
}

func decodeJSON[T any](t *testing.T, out string) T {
	t.Helper()
	var v T
	start := strings.IndexAny(out, "{[")
	require.GreaterOrEqual(t, start, 0, "no JSON in %q", out)
	require.NoError(t, json.Unmarshal([]byte(out[start:]), &v), "decode %q", out)
	return v
}

func signingKeyFixture(t *testing.T) *releasesigningtest.Fixture {
	t.Helper()
	perm := func(action string) string { return auth.ResourceAttestationSigningKeys + ":" + action }
	return releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission,
		perm(auth.ActionGet), perm(auth.ActionList), perm(auth.ActionBind))
}

// generateAppKey makes the tenant key a binding names and returns its public key.
func generateAppKey(t *testing.T, f *releasesigningtest.Fixture) crypto.PublicKey {
	t.Helper()
	// Generated as the key's own tenant, as releasesigningtest.New does: a
	// caller with no identity is the system tenant and may not name another
	// tenant's key.
	resp, err := f.Service.GenerateKey(releasesigningtest.Context(releasesigningtest.Tenant), &transport.GenerateKeyRequest{
		KeyID: signingKeyAppKey, Backend: "software", KeyType: "signing",
		Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(resp.PublicKeyPEM))
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	return pub
}

// signingKeyRouter serves the REST signing-key handlers as the tenant's
// identity; QUIC serves the same router over HTTP/3.
func signingKeyRouter(f *releasesigningtest.Fixture) http.Handler {
	h := rest.NewSigningKeyHandlers(f.Service)
	identity := releasesigningtest.Identity(releasesigningtest.Tenant)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"healthy"}`))
	})
	mux.HandleFunc("PUT "+wire.SigningKeysPath, h.SetHandler)
	mux.HandleFunc("GET "+wire.SigningKeysPath, h.ListHandler)
	mux.HandleFunc("GET "+wire.SigningKeyBindingPath, h.GetHandler)
	mux.HandleFunc("DELETE "+wire.SigningKeyBindingPath, h.DeleteHandler)
	mux.HandleFunc("GET "+wire.SigningKeyResolvePath, h.ResolveHandler)
	mux.HandleFunc("POST "+wire.SigningKeySignPath, h.SignHandler)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mux.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
	})
}

// signingKeyMCP serves the xkms MCP tools over streamable HTTP at /mcp for
// the fixture tenant's identity, as xkmsd does: the public tools the API
// module registers, and the tools go-qrdb v0.59 derives from KeystoreService,
// which carry the signing-key RPCs.
func signingKeyMCP(t *testing.T, f *releasesigningtest.Fixture) http.Handler {
	t.Helper()
	backend, err := xkmsmcp.NewServer(&xkmsmcp.Config{XKMSService: f.Service, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	m, err := apimodule.NewModule(func() *xkms.XKMSService { return f.Service },
		apimodule.WithMCPServer(func() *xkmsmcp.Server { return backend }))
	require.NoError(t, err)
	srv := mcpserver.NewMCPServer("xkms-signing-key-it", "0.0.0", mcpserver.WithToolCapabilities(true))
	m.RegisterMCP(srv)
	addDerivedKeystoreTools(srv, xkmsgrpc.NewService(auth.NewAuthorizer(nil), nil, f.Service))
	h := mcpserver.NewStreamableHTTPServer(srv, mcpserver.WithEndpointPath("/mcp"))
	identity := releasesigningtest.Identity(releasesigningtest.Tenant)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(auth.WithIdentity(r.Context(), identity)))
	})
}

// addDerivedKeystoreTools adds to srv one tool per KeystoreService unary RPC,
// named and shaped as go-qrdb v0.59 derives them: the full method with "." and
// "/" replaced by "_", the request message in protojson as the arguments
// object, and the reply message in protojson as the text result. Each tool
// dispatches to svc with the tool call's context, which carries the caller's
// identity.
func addDerivedKeystoreTools(srv *mcpserver.MCPServer, svc pb.KeystoreServiceServer) {
	desc := &pb.KeystoreService_ServiceDesc
	toolName := strings.NewReplacer(".", "_", "/", "_")
	for _, md := range desc.Methods {
		handler := md.Handler
		srv.AddTool(mcpgo.Tool{Name: toolName.Replace(desc.ServiceName + "/" + md.MethodName)},
			func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
				args, err := json.Marshal(req.GetArguments())
				if err != nil {
					return mcpgo.NewToolResultError(err.Error()), nil
				}
				reply, err := handler(svc, ctx, func(in any) error {
					msg, ok := in.(proto.Message)
					if !ok {
						return fmt.Errorf("request %T is not a proto message", in)
					}
					return protojson.Unmarshal(args, msg)
				}, nil)
				if err != nil {
					return mcpgo.NewToolResultError(status.Convert(err).Message()), nil
				}
				msg, ok := reply.(proto.Message)
				if !ok {
					return mcpgo.NewToolResultError(fmt.Sprintf("reply %T is not a proto message", reply)), nil
				}
				out, err := protojson.Marshal(msg)
				if err != nil {
					return mcpgo.NewToolResultError(err.Error()), nil
				}
				return mcpgo.NewToolResultText(string(out)), nil
			})
	}
}

// serveSigningKeyGRPC serves the gRPC keystore service over TLS as the
// tenant's identity and returns its address.
func serveSigningKeyGRPC(t *testing.T, tlsCfg *tls.Config, f *releasesigningtest.Fixture, network, address string) string {
	t.Helper()
	identity := releasesigningtest.Identity(releasesigningtest.Tenant)
	srv := grpclib.NewServer(
		grpclib.Creds(credentials.NewTLS(tlsCfg)),
		grpclib.UnaryInterceptor(func(ctx context.Context, req any, _ *grpclib.UnaryServerInfo, next grpclib.UnaryHandler) (any, error) {
			return next(auth.WithIdentity(ctx, identity), req)
		}),
	)
	pb.RegisterKeystoreServiceServer(srv, xkmsgrpc.NewService(auth.NewAuthorizer(nil), nil, f.Service))
	lis, err := net.Listen(network, address)
	require.NoError(t, err)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

func serveSigningKeyHTTP3(t *testing.T, tlsCfg *tls.Config, handler http.Handler) string {
	t.Helper()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	require.NoError(t, err)
	srv := &http3.Server{TLSConfig: tlsCfg, Handler: handler}
	go func() { _ = srv.Serve(udpConn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = udpConn.Close()
	})
	addr, ok := udpConn.LocalAddr().(*net.UDPAddr)
	require.True(t, ok)
	return fmt.Sprintf("127.0.0.1:%d", addr.Port)
}

// loopbackCert makes a self-signed 127.0.0.1 server certificate and writes
// it as the CA file the CLI's --tls-ca reads.
func loopbackCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"}, // gRPC's authority for a unix socket
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	caFile := filepath.Join(t.TempDir(), "ca.crt")
	require.NoError(t, os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, caFile
}

// xkmsctlBinary returns $KEYSTORE_CLI_BIN, as the CLI integration suites
// do, or builds xkmsctl with this test binary's build tags less integration.
func xkmsctlBinary(t *testing.T) string {
	t.Helper()
	if bin := os.Getenv("KEYSTORE_CLI_BIN"); bin != "" {
		return bin
	}
	var tags []string
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key != "-tags" {
				continue
			}
			for _, tag := range strings.Split(s.Value, ",") {
				if tag != "" && tag != "integration" {
					tags = append(tags, tag)
				}
			}
		}
	}
	// The test runs in its package directory; runtime.Caller names no
	// source path under -trimpath (#2309).
	wd, err := os.Getwd()
	require.NoError(t, err)
	root := filepath.Join(wd, "..", "..", "..")
	bin := filepath.Join(t.TempDir(), "xkmsctl")
	cmd := exec.Command("go", "build", "-tags", strings.Join(tags, ","), "-o", bin, "./cmd/xkmsctl")
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "build xkmsctl: %s", out)
	return bin
}
