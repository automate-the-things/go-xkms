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

package xkms

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbgrpc "github.com/jeremyhahn/go-qrdb/sdk/go/transport/grpc"
	qrdbmcp "github.com/jeremyhahn/go-qrdb/sdk/go/transport/mcp"
	qrdbrest "github.com/jeremyhahn/go-qrdb/sdk/go/transport/rest"
	qrdbunix "github.com/jeremyhahn/go-qrdb/sdk/go/transport/unix"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestOpenSecrets_ProtocolTable(t *testing.T) {
	workDir, err := os.Getwd()
	require.NoError(t, err)
	for _, tt := range []struct {
		protocol Protocol
		address  string
		want     any
		dials    string
	}{
		{ProtocolREST, "", &qrdbrest.Transport{}, "https://localhost:8443"},
		{ProtocolREST, "node.example:1", &qrdbrest.Transport{}, "https://node.example:1"},
		{ProtocolGRPC, "", &qrdbgrpc.Transport{}, "localhost:9443"},
		{ProtocolGRPC, "https://node.example:1", &qrdbgrpc.Transport{}, "node.example:1"},
		{ProtocolMCP, "", &qrdbmcp.Transport{}, "https://localhost:9444/mcp"},
		{ProtocolMCP, "https://node.example:1/other", &qrdbmcp.Transport{}, "https://node.example:1/other"},
		{ProtocolUnix, "/run/xkms.sock", &qrdbunix.Transport{}, "/run/xkms.sock"},
		{ProtocolUnixGRPC, "", &qrdbunix.Transport{}, filepath.Join(workDir, DefaultUnixSocketPath)},
	} {
		t.Run(string(tt.protocol)+" "+tt.address, func(t *testing.T) {
			tr, err := newSecretsTransport(tt.protocol, &BackendConfig{Address: tt.address})
			require.NoError(t, err)
			assert.IsType(t, tt.want, tr)
			dials, err := secretsAddress(tt.protocol, tt.address)
			require.NoError(t, err)
			assert.Equal(t, tt.dials, dials)
		})
	}
}

func TestOpenSecrets_HTTP3AndUSBRefused(t *testing.T) {
	for _, protocol := range []Protocol{ProtocolQUIC, "usb", ProtocolEmbedded, "other"} {
		conn, err := OpenSecrets(t.Context(), &BackendConfig{Protocol: protocol, Address: "localhost:1"})
		require.Nil(t, conn)
		var refused *SecretsTransportUnsupportedError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, protocol, refused.Protocol)
		require.ErrorIs(t, err, ErrUnsupportedProtocol)
		for _, name := range []string{"rest", "grpc", "unix", "mcp"} {
			assert.Contains(t, err.Error(), name)
		}
	}
}

// TestOpenSecrets_TokenNeedsTLS shows that a token never travels in the
// clear: an http address is refused, and a plaintext listener sees no call.
func TestOpenSecrets_TokenNeedsTLS(t *testing.T) {
	for _, protocol := range []Protocol{ProtocolREST, ProtocolGRPC, ProtocolMCP} {
		cfg := &BackendConfig{Protocol: protocol, Address: "http://localhost:1"}
		if protocol == ProtocolGRPC {
			cfg.JWTToken = "session-token"
		}
		_, err := OpenSecrets(t.Context(), cfg)
		var plaintext *SecretsPlaintextError
		require.ErrorAs(t, err, &plaintext, "%s", protocol)
		assert.Equal(t, "http://localhost:1", plaintext.Address)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	seen := &bearerLog{}
	serveBearerLog(t, listener, seen)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, err = OpenSecrets(ctx, &BackendConfig{
		Protocol: ProtocolGRPC, Address: listener.Addr().String(), JWTToken: "session-token",
	})
	var refused *SecretsConnectError
	require.ErrorAs(t, err, &refused)
	assert.Empty(t, seen.calls(), "a plaintext server must not see a call")
}

func TestOpenSecrets_FieldTheProtocolCannotCarry(t *testing.T) {
	headers := map[string]string{"X-Test": "1"}
	for _, tt := range []struct {
		field string
		cfg   BackendConfig
	}{
		{"JWTToken", BackendConfig{Protocol: ProtocolREST, JWTToken: "session-token"}},
		{"JWTToken", BackendConfig{Protocol: ProtocolMCP, JWTToken: "session-token"}},
		{"Headers", BackendConfig{Protocol: ProtocolREST, Headers: headers}},
		{"Headers", BackendConfig{Protocol: ProtocolGRPC, Headers: headers}},
		{"Headers", BackendConfig{Protocol: ProtocolUnix, Headers: headers}},
		{"Headers", BackendConfig{Protocol: ProtocolMCP, Headers: headers}},
	} {
		_, err := OpenSecrets(t.Context(), &tt.cfg)
		var refused *SecretsFieldUnsupportedError
		require.ErrorAs(t, err, &refused)
		assert.Equal(t, tt.field, refused.Field)
		assert.Equal(t, tt.cfg.Protocol, refused.Protocol)
		assert.NotContains(t, err.Error(), "session-token")
	}
}

func TestOpenSecrets_IncompleteTLSMaterial(t *testing.T) {
	for missing, cfg := range map[string]*BackendConfig{
		"TLSKeyFile":  {TLSCertFile: "client.pem"},
		"TLSCertFile": {TLSKeyFile: "client.key"},
	} {
		for _, protocol := range []Protocol{ProtocolREST, ProtocolGRPC, ProtocolUnix, ProtocolMCP} {
			cfg.Protocol = protocol
			_, err := OpenSecrets(t.Context(), cfg)
			var incomplete *IncompleteTLSMaterialError
			require.ErrorAs(t, err, &incomplete)
			assert.Equal(t, missing, incomplete.Missing)
		}
	}
	_, err := OpenSecrets(t.Context(), &BackendConfig{TLSCAFile: filepath.Join(t.TempDir(), "absent.pem")})
	require.ErrorIs(t, err, os.ErrNotExist)
}

// TestOpenSecrets_TokenOnEveryCall calls every verb over gRPC and the Unix
// socket and reads the token off each call at the server.
func TestOpenSecrets_TokenOnEveryCall(t *testing.T) {
	cert := newTestClientCertificate(t)
	for protocol, network := range map[Protocol][2]string{
		ProtocolGRPC: {"tcp", "127.0.0.1:0"},
		ProtocolUnix: {"unix", filepath.Join(t.TempDir(), "s.sock")},
	} {
		t.Run(string(protocol), func(t *testing.T) {
			listener, err := net.Listen(network[0], network[1])
			require.NoError(t, err)
			seen := &bearerLog{}
			serveBearerLog(t, listener, seen, grpc.Creds(credentials.NewServerTLSFromCert(&cert)))

			conn, err := OpenSecrets(t.Context(), &BackendConfig{
				Protocol: protocol, Address: listener.Addr().String(), JWTToken: "session-token",
				SPKIPin: testSPKIPin(t, cert),
			})
			require.NoError(t, err)
			t.Cleanup(func() { _ = conn.Close() })

			// Every method of the two client interfaces, so a new verb is
			// called here without a change to this test.
			for _, face := range []reflect.Type{reflect.TypeFor[SecretsClient](), reflect.TypeFor[SecretsLifecycleClient]()} {
				for i := range face.NumMethod() {
					name := face.Method(i).Name
					before := len(seen.calls())
					callWithZeroArguments(t, conn, name)
					require.Greater(t, len(seen.calls()), before, "%s must reach the server", name)
				}
			}
			for _, call := range seen.calls() {
				assert.Equal(t, []string{"Bearer session-token"}, call.authorization, call.method)
			}
		})
	}
}

func TestOpenSecrets_Pin(t *testing.T) {
	cert := newTestClientCertificate(t)
	other := newTestClientCertificate(t)
	state := tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert.Leaf}}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(caFile,
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Leaf.Raw}), 0o600))

	for name, cfg := range map[string]BackendConfig{
		"pin alone":      {},
		"with a CA file": {TLSCAFile: caFile},
		"with a config":  {TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}},
	} {
		t.Run(name, func(t *testing.T) {
			cfg.SPKIPin = testSPKIPin(t, cert)
			got, err := secretsTLSConfig(&cfg)
			require.NoError(t, err)
			require.NoError(t, got.VerifyConnection(state))
			assert.Equal(t, name == "pin alone", got.InsecureSkipVerify, "only a pin alone replaces the chain check")

			cfg.SPKIPin = testSPKIPin(t, other)
			got, err = secretsTLSConfig(&cfg)
			require.NoError(t, err)
			require.Error(t, got.VerifyConnection(state))
		})
	}

	refusal := &SecretsPlaintextError{Address: "caller's own check"}
	got, err := secretsTLSConfig(&BackendConfig{SPKIPin: testSPKIPin(t, cert), TLSConfig: &tls.Config{
		MinVersion:       tls.VersionTLS13,
		VerifyConnection: func(tls.ConnectionState) error { return refusal },
	}})
	require.NoError(t, err)
	require.ErrorIs(t, got.VerifyConnection(state), refusal, "the caller's check still runs beside the pin")
}

// testSPKIPin returns the pin of a certificate's key.
func testSPKIPin(t *testing.T, cert tls.Certificate) string {
	t.Helper()
	pin, err := ComputeSPKIPin(cert.Leaf)
	require.NoError(t, err)
	return pin
}

// bearerCall is one call a bearerLog server saw.
type bearerCall struct {
	method        string
	authorization []string
}

// bearerLog records the calls of a server.
type bearerLog struct {
	mu   sync.Mutex
	seen []bearerCall
}

func (l *bearerLog) calls() []bearerCall {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]bearerCall(nil), l.seen...)
}

// serveBearerLog serves gRPC on listener: the health check
// answers a status and every other method an empty message.
func serveBearerLog(t *testing.T, listener net.Listener, log *bearerLog, opts ...grpc.ServerOption) {
	t.Helper()
	server := grpc.NewServer(append(opts, grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
		method, _ := grpc.MethodFromServerStream(stream)
		md, _ := metadata.FromIncomingContext(stream.Context())
		log.mu.Lock()
		log.seen = append(log.seen, bearerCall{method: method, authorization: md.Get("authorization")})
		log.mu.Unlock()
		if err := stream.RecvMsg(&emptypb.Empty{}); err != nil {
			return err
		}
		if strings.HasSuffix(method, "/Health") {
			// The first field of go-qrdb's answer is the status, which its
			// client waits for before it calls the connection open.
			return stream.SendMsg(wrapperspb.String("ok"))
		}
		return stream.SendMsg(&emptypb.Empty{})
	}))...)
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
}

// callWithZeroArguments calls a method of conn with a context, a name for
// each string and a request that carries only a name for each pointer. The
// answer does not matter to the caller, only that the call was sent.
func callWithZeroArguments(t *testing.T, conn SecretsConn, name string) {
	t.Helper()
	method := reflect.ValueOf(conn).MethodByName(name)
	require.True(t, method.IsValid(), "%s", name)
	args := []reflect.Value{reflect.ValueOf(t.Context())}
	for i := 1; i < method.Type().NumIn(); i++ {
		in := method.Type().In(i)
		switch in.Kind() {
		case reflect.String:
			args = append(args, reflect.ValueOf("name"))
		case reflect.Pointer:
			request := reflect.New(in.Elem())
			if field := request.Elem().FieldByName("Name"); field.IsValid() {
				field.SetString("name")
			}
			args = append(args, request)
		default:
			args = append(args, reflect.ValueOf([]byte("value")))
		}
	}
	for _, out := range method.Call(args) {
		if buffer, ok := out.Interface().(*SecretsBuffer); ok && buffer != nil {
			buffer.Destroy()
		}
	}
}
