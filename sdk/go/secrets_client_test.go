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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// secretsCall is one request a fake secrets server received.
type secretsCall struct {
	method        string
	authorization []string
	extra         []string
}

// secretsFake is a TLS server that requires a client certificate, answers
// every call with an empty message and records it.
type secretsFake struct {
	mu    sync.Mutex
	calls []secretsCall
}

func (f *secretsFake) record(c secretsCall) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, c)
}

// taken returns the calls so far and forgets them.
func (f *secretsFake) taken() []secretsCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	calls := f.calls
	f.calls = nil
	return calls
}

// secretsTLSPair writes a certificate that names the server and the client
// alike and is its own CA.
func secretsTLSPair(t *testing.T) (certFile, keyFile string, serverTLS *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "secrets-client-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:              []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	dir := t.TempDir()
	certFile, keyFile = filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if err := errors.Join(os.WriteFile(certFile, certPEM, 0o600), os.WriteFile(keyFile, keyPEM, 0o600)); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	return certFile, keyFile, &tls.Config{
		Certificates: []tls.Certificate{pair},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		MinVersion:   tls.VersionTLS13,
	}
}

// startSecretsFake serves protocol and returns the address OpenSecrets dials.
// A nil serverTLS serves gRPC in plaintext.
func startSecretsFake(t *testing.T, protocol Protocol, serverTLS *tls.Config) (*secretsFake, string) {
	t.Helper()
	network, address := "tcp", "127.0.0.1:0"
	if protocol == ProtocolUnix || protocol == ProtocolUnixGRPC {
		network, address = "unix", filepath.Join(t.TempDir(), "s.sock")
	}
	listener, err := net.Listen(network, address)
	if err != nil {
		t.Fatal(err)
	}
	return serveSecretsFake(t, protocol, serverTLS, listener), listener.Addr().String()
}

// serveSecretsFake serves protocol on listener until the test ends.
func serveSecretsFake(t *testing.T, protocol Protocol, serverTLS *tls.Config, listener net.Listener) *secretsFake {
	t.Helper()
	fake := &secretsFake{}
	if protocol == ProtocolREST || protocol == ProtocolMCP {
		srv := httptest.NewUnstartedServer(http.HandlerFunc(fake.serveHTTP))
		_ = srv.Listener.Close()
		srv.Listener = listener
		srv.TLS = serverTLS
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return fake
	}
	opts := []grpc.ServerOption{grpc.UnknownServiceHandler(fake.serveGRPC)}
	if serverTLS != nil {
		opts = append(opts, grpc.Creds(credentials.NewTLS(serverTLS)))
	}
	srv := grpc.NewServer(opts...)
	go func() { _ = srv.Serve(listener) }()
	t.Cleanup(srv.Stop)
	return fake
}

func (f *secretsFake) serveGRPC(_ any, stream grpc.ServerStream) error {
	method, _ := grpc.MethodFromServerStream(stream)
	md, _ := metadata.FromIncomingContext(stream.Context())
	f.record(secretsCall{method: method, authorization: md.Get("authorization"), extra: md.Get("x-request-source")})
	if err := stream.RecvMsg(&emptypb.Empty{}); err != nil {
		return err
	}
	if strings.HasSuffix(method, "/Health") {
		// The first field of go-qrdb's HealthResponse is its status.
		return stream.SendMsg(wrapperspb.String("ok"))
	}
	return stream.SendMsg(&emptypb.Empty{})
}

func (f *secretsFake) serveHTTP(w http.ResponseWriter, r *http.Request) {
	method := r.Method + " " + r.URL.Path
	answer := any(map[string]any{})
	if r.URL.Path == "/mcp" {
		var rpc struct {
			ID     any    `json:"id"`
			Method string `json:"method"`
			Params struct {
				Name string `json:"name"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&rpc); err != nil || rpc.ID == nil {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		method = strings.TrimSpace(rpc.Method + " " + rpc.Params.Name)
		result := map[string]any{"content": []any{map[string]any{"type": "text", "text": "{}"}}}
		if rpc.Method == "initialize" {
			result = map[string]any{
				"protocolVersion": "2025-06-18", "capabilities": map[string]any{},
				"serverInfo": map[string]any{"name": "fake", "version": "1"},
			}
		}
		answer = map[string]any{"jsonrpc": "2.0", "id": rpc.ID, "result": result}
	}
	f.record(secretsCall{method: method, authorization: r.Header.Values("Authorization")})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(answer)
}

func secretsTestContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// callEverySecretsVerb calls each verb of client once and hands its name and
// what the server received to check.
func callEverySecretsVerb(t *testing.T, client any, fake *secretsFake, check func(verb string, calls []secretsCall)) {
	t.Helper()
	// The empty answer is not a valid one for every verb; what counts is what
	// the server received.
	callEverySecretsVerbIn(secretsTestContext(t), t, client, fake, func(verb string, calls []secretsCall, _ error) {
		check(verb, calls)
	})
}

// callEverySecretsVerbIn does so with the context ctx, and hands check the
// error of the call too.
func callEverySecretsVerbIn(ctx context.Context, t *testing.T, client any, fake *secretsFake, check func(verb string, calls []secretsCall, err error)) {
	t.Helper()
	value := reflect.ValueOf(client)
	verbs := 0
	for i := range value.NumMethod() {
		verb := value.Type().Method(i).Name
		if !strings.HasPrefix(verb, "Credential") {
			continue
		}
		verbs++
		method := value.Method(i)
		args := []reflect.Value{reflect.ValueOf(ctx)}
		for a := 1; a < method.Type().NumIn(); a++ {
			switch in := method.Type().In(a); in.Kind() {
			case reflect.String:
				args = append(args, reflect.ValueOf("db-password"))
			case reflect.Slice:
				args = append(args, reflect.ValueOf([]byte("value")))
			default:
				req := reflect.New(in.Elem())
				if name := req.Elem().FieldByName("Name"); name.IsValid() {
					name.SetString("db-password")
				}
				args = append(args, req)
			}
		}
		results := method.Call(args)
		err, _ := results[len(results)-1].Interface().(error)
		check(verb, fake.taken(), err)
	}
	if verbs != 19 {
		t.Fatalf("called %d verbs, want go-qrdb's 19", verbs)
	}
}

func TestOpenSecrets_ProtocolTable(t *testing.T) {
	certFile, keyFile, serverTLS := secretsTLSPair(t)
	pair, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := ComputeSPKIPin(pair.Leaf)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		protocol Protocol
		scheme   string
	}{
		{"rest", ProtocolREST, ""},
		{"rest_url", ProtocolREST, "https://"},
		{"grpc", ProtocolGRPC, ""},
		{"grpc_url", ProtocolGRPC, "grpcs://"},
		{"unix", ProtocolUnix, ""},
		{"unix_url", ProtocolUnix, "unix://"},
		{"unix_grpc", ProtocolUnixGRPC, ""},
		{"unix_by_default", "", ""},
		{"mcp", ProtocolMCP, ""},
		{"mcp_url", ProtocolMCP, "mcps://"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			serve := tc.protocol
			if serve == "" {
				serve = ProtocolUnix
			}
			fake, address := startSecretsFake(t, serve, serverTLS)
			client, err := OpenSecrets(secretsTestContext(t), &BackendConfig{
				Protocol: tc.protocol, Address: tc.scheme + address,
				TLSCertFile: certFile, TLSKeyFile: keyFile, TLSCAFile: certFile,
			})
			if err != nil {
				t.Fatalf("OpenSecrets: %v", err)
			}
			if len(fake.taken()) == 0 {
				t.Fatal("OpenSecrets answered before it had reached the server")
			}
			callEverySecretsVerb(t, client, fake, func(verb string, calls []secretsCall) {
				if len(calls) == 0 {
					t.Errorf("%s never reached the server", verb)
				}
				for _, call := range calls {
					if len(call.authorization) != 0 {
						t.Errorf("%s carried a token nobody configured", verb)
					}
				}
			})
			if err := client.Close(); err != nil {
				t.Fatalf("Close: %v", err)
			}
		})
	}

	for _, protocol := range []Protocol{ProtocolGRPC, ProtocolUnix} {
		t.Run(string(protocol)+"_token_on_each_call", func(t *testing.T) {
			fake, address := startSecretsFake(t, protocol, serverTLS)
			client, err := OpenSecrets(secretsTestContext(t), &BackendConfig{
				Protocol: protocol, Address: address, JWTToken: "a-token",
				Headers:     map[string]string{"X-Request-Source": "test", "Authorization": "Bearer other"},
				TLSCertFile: certFile, TLSKeyFile: keyFile, TLSCAFile: certFile,
			})
			if err != nil {
				t.Fatalf("OpenSecrets: %v", err)
			}
			defer func() { _ = client.Close() }()
			check := func(verb string, calls []secretsCall) {
				if len(calls) == 0 {
					t.Errorf("%s never reached the server", verb)
				}
				for _, call := range calls {
					if !slices.Equal(call.authorization, []string{"Bearer a-token"}) || !slices.Equal(call.extra, []string{"test"}) {
						t.Errorf("%s: %s carried authorization %q and header %q", verb, call.method, call.authorization, call.extra)
					}
				}
			}
			check("the dial", fake.taken())
			callEverySecretsVerb(t, client, fake, check)
		})
	}

	t.Run("spki_pin", func(t *testing.T) {
		for _, material := range []BackendConfig{
			{TLSCertFile: certFile, TLSKeyFile: keyFile},
			{TLSCertFile: certFile, TLSKeyFile: keyFile, TLSCAFile: certFile},
			{TLSConfig: &tls.Config{Certificates: []tls.Certificate{pair}, RootCAs: serverTLS.ClientCAs, MinVersion: tls.VersionTLS13}},
		} {
			fake, address := startSecretsFake(t, ProtocolREST, serverTLS)
			cfg := material
			cfg.Protocol, cfg.Address, cfg.SPKIPin = ProtocolREST, address, pin
			client, err := OpenSecrets(secretsTestContext(t), &cfg)
			if err != nil {
				t.Fatalf("the server's own pin: %v", err)
			}
			_ = client.Close()
			fake.taken()
			cfg.SPKIPin = strings.Repeat("0", len(pin))
			if client, err := OpenSecrets(secretsTestContext(t), &cfg); err == nil {
				_ = client.Close()
				t.Fatal("OpenSecrets accepted a server with another key than the pinned one")
			}
			if calls := fake.taken(); len(calls) != 0 {
				t.Fatalf("a request reached the server behind a wrong pin: %v", calls)
			}
		}
	})

	t.Run("nobody_answers", func(t *testing.T) {
		client, err := OpenSecrets(secretsTestContext(t), &BackendConfig{Address: filepath.Join(t.TempDir(), "none.sock")})
		if err == nil || client != nil {
			t.Fatalf("OpenSecrets = %v, %v; want an error and no client", client, err)
		}
	})
}

func TestOpenSecrets_HTTP3AndUSBRefused(t *testing.T) {
	for _, protocol := range []Protocol{ProtocolQUIC, "usb", ProtocolEmbedded, "carrier-pigeon"} {
		client, err := OpenSecrets(secretsTestContext(t), &BackendConfig{Protocol: protocol, Address: "localhost:1", TLSEnabled: true})
		var unsupported *SecretsTransportUnsupportedError
		if client != nil || !errors.As(err, &unsupported) || unsupported.Protocol != protocol {
			t.Fatalf("%s: OpenSecrets = %v, %v", protocol, client, err)
		}
		if !errors.Is(err, ErrUnsupportedProtocol) {
			t.Errorf("%s: %v does not match ErrUnsupportedProtocol", protocol, err)
		}
		for _, served := range []Protocol{ProtocolREST, ProtocolGRPC, ProtocolUnix, ProtocolMCP} {
			if !strings.Contains(err.Error(), string(served)) {
				t.Errorf("%q does not name %s", err, served)
			}
		}
	}
}

// undialledAddress returns the address of a listener that fails the test when
// anything connects to it.
func undialledAddress(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.Close()
			t.Error("the refused configuration was dialled")
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	return listener.Addr().String()
}

func TestOpenSecrets_TokenNeedsTLS(t *testing.T) {
	for _, protocol := range []Protocol{ProtocolREST, ProtocolGRPC, ProtocolMCP} {
		for name, cfg := range map[string]BackendConfig{
			"token":  {JWTToken: "a-token"},
			"header": {Headers: map[string]string{"X-API-Key": "a-key"}},
		} {
			t.Run(string(protocol)+"_"+name, func(t *testing.T) {
				cfg.Protocol, cfg.Address = protocol, undialledAddress(t)
				_, err := OpenSecrets(secretsTestContext(t), &cfg)
				var plaintext *secretsPlaintextTokenError
				if !errors.As(err, &plaintext) || !errors.Is(err, ErrInvalidRequest) {
					t.Fatalf("OpenSecrets = %v, want the refusal of a token without TLS", err)
				}
				if strings.Contains(err.Error(), "a-token") || strings.Contains(err.Error(), "a-key") {
					t.Fatalf("%q shows the credential", err)
				}
			})
		}
	}

	// go-qrdb's REST and MCP clients have no place for a token. The call must
	// not go out as somebody else.
	for _, protocol := range []Protocol{ProtocolREST, ProtocolMCP} {
		t.Run(string(protocol)+"_cannot_carry_it", func(t *testing.T) {
			_, err := OpenSecrets(secretsTestContext(t), &BackendConfig{
				Protocol: protocol, Address: undialledAddress(t), TLSEnabled: true, JWTToken: "a-token",
			})
			var unsupported *secretsTokenUnsupportedError
			if !errors.As(err, &unsupported) || !errors.Is(err, ErrNotSupported) {
				t.Fatalf("OpenSecrets = %v, want ErrNotSupported", err)
			}
			if !strings.Contains(err.Error(), string(protocol)) {
				t.Errorf("%q does not name %s", err, protocol)
			}
		})
	}

	t.Run("plaintext_scheme_beside_tls", func(t *testing.T) {
		for scheme, protocol := range map[string]Protocol{"http://": ProtocolREST, "mcp://": ProtocolMCP} {
			_, err := OpenSecrets(secretsTestContext(t), &BackendConfig{
				Protocol: protocol, Address: scheme + undialledAddress(t), TLSEnabled: true,
			})
			if !errors.Is(err, errSecretsPlaintextScheme) {
				t.Errorf("%s: OpenSecrets = %v, want the refusal of a plaintext scheme", scheme, err)
			}
		}
	})

	t.Run("scheme_of_another_protocol", func(t *testing.T) {
		for scheme, protocol := range map[string]Protocol{
			"grpc://": ProtocolREST, "https://": ProtocolGRPC, "mcps://": ProtocolGRPC, "unix://": ProtocolMCP, "ftp://": ProtocolREST,
		} {
			_, err := OpenSecrets(secretsTestContext(t), &BackendConfig{Protocol: protocol, Address: scheme + undialledAddress(t)})
			var invalid *InvalidURLError
			if !errors.As(err, &invalid) {
				t.Errorf("%s for %s: OpenSecrets = %v, want *InvalidURLError", scheme, protocol, err)
			}
		}
	})
}

// go-qrdb's gRPC client sends the outgoing metadata of the caller's context,
// so on a plaintext connection a context with any is refused, whatever the
// entry is called.
func TestOpenSecrets_CallMetadataNeedsTLS(t *testing.T) {
	const secret = "a-credential"
	for _, key := range []string{"authorization", "x-request-source"} {
		t.Run(key, func(t *testing.T) {
			loaded := metadata.AppendToOutgoingContext(secretsTestContext(t), key, secret)
			refused := func(what string, err error) {
				t.Helper()
				var plaintext *secretsPlaintextTokenError
				if !errors.As(err, &plaintext) || !errors.Is(err, ErrInvalidRequest) {
					t.Errorf("%s = %v, want the refusal of a header without TLS", what, err)
				} else if strings.Contains(err.Error(), secret) {
					t.Errorf("%s: %q shows the credential", what, err)
				}
			}

			client, err := OpenSecrets(loaded, &BackendConfig{Protocol: ProtocolGRPC, Address: undialledAddress(t)})
			if client != nil {
				t.Error("OpenSecrets returned a client beside the refusal")
			}
			refused("OpenSecrets", err)

			fake, address := startSecretsFake(t, ProtocolGRPC, nil)
			client, err = OpenSecrets(secretsTestContext(t), &BackendConfig{Protocol: ProtocolGRPC, Address: address})
			if err != nil {
				t.Fatalf("OpenSecrets without metadata: %v", err)
			}
			defer func() { _ = client.Close() }()
			fake.taken()
			callEverySecretsVerbIn(loaded, t, client, fake, func(verb string, calls []secretsCall, err error) {
				refused(verb, err)
				if len(calls) != 0 {
					t.Errorf("%s was sent: %v", verb, calls)
				}
			})
			callEverySecretsVerb(t, client, fake, func(verb string, calls []secretsCall) {
				if len(calls) == 0 {
					t.Errorf("%s without metadata never reached the server", verb)
				}
			})
		})
	}

	certFile, keyFile, serverTLS := secretsTLSPair(t)
	for _, protocol := range []Protocol{ProtocolGRPC, ProtocolUnix} {
		t.Run(string(protocol)+"_with_tls", func(t *testing.T) {
			fake, address := startSecretsFake(t, protocol, serverTLS)
			loaded := metadata.AppendToOutgoingContext(secretsTestContext(t), "x-request-source", "caller")
			client, err := OpenSecrets(loaded, &BackendConfig{
				Protocol: protocol, Address: address,
				TLSCertFile: certFile, TLSKeyFile: keyFile, TLSCAFile: certFile,
			})
			if err != nil {
				t.Fatalf("OpenSecrets: %v", err)
			}
			defer func() { _ = client.Close() }()
			check := func(verb string, calls []secretsCall, _ error) {
				if len(calls) == 0 {
					t.Errorf("%s never reached the server", verb)
				}
				for _, call := range calls {
					if !slices.Equal(call.extra, []string{"caller"}) {
						t.Errorf("%s carried metadata %q", verb, call.extra)
					}
				}
			}
			check("the dial", fake.taken(), nil)
			callEverySecretsVerbIn(loaded, t, client, fake, check)
		})
	}
}

// listenOnDefaultPort listens on port of localhost, where OpenSecrets dials an
// empty address. It waits for a port somebody else holds, and fails the test
// when the port does not become free.
func listenOnDefaultPort(t *testing.T, port string) net.Listener {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", port))
		if err == nil {
			// localhost may also be ::1, where nobody else may answer.
			other, otherErr := net.Listen("tcp", net.JoinHostPort("::1", port))
			if otherErr == nil {
				_ = other.Close()
			}
			if !errors.Is(otherErr, syscall.EADDRINUSE) {
				return listener
			}
			_ = listener.Close()
			err = otherErr
		}
		if time.Now().After(deadline) {
			t.Fatalf("this test needs the default port %s of localhost: %v", port, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// secretsHandshakes accepts every connection on listener as a TLS server and
// closes it after the handshake. The function it returns waits for the first
// handshake, stops the server and returns the result of each.
func secretsHandshakes(t *testing.T, listener net.Listener, serverTLS *tls.Config) func() []error {
	t.Helper()
	var results []error
	first, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			results = append(results, tls.Server(conn, serverTLS).Handshake())
			_ = conn.Close()
			if len(results) == 1 {
				close(first)
			}
		}
	}()
	stop := func() []error {
		_ = listener.Close()
		<-done
		return results
	}
	t.Cleanup(func() { _ = stop() })
	return func() []error {
		select {
		case <-first:
		case <-time.After(10 * time.Second):
		}
		return stop()
	}
}

// xkmsd serves secrets over TLS alone, so an address nobody configured is the
// default host and port with TLS on every network protocol. The client always
// authenticates the server: with the trust the caller names, or else with the
// system's roots, which do not know the certificate of this test. The port is
// the same in every subtest, so each has a certificate of its own: a late
// connection of an earlier client does not pass for one of its client.
func TestOpenSecrets_EmptyAddressMeansTLS(t *testing.T) {
	for protocol, port := range map[Protocol]string{
		ProtocolREST: "8443",
		ProtocolGRPC: "9443",
		ProtocolMCP:  "9444",
	} {
		for _, tc := range []struct {
			name                   string
			certificate, ca, roots bool
		}{
			{"client_certificate_and_ca", true, true, false},
			{"ca_file", false, true, false},
			{"tls_config_with_roots", false, false, true},
			{"client_certificate", true, false, false},
			{"neither", false, false, false},
		} {
			t.Run(string(protocol)+"_"+tc.name, func(t *testing.T) {
				certFile, keyFile, serverTLS := secretsTLSPair(t)
				serverTLS.ClientAuth = tls.VerifyClientCertIfGiven
				cfg := BackendConfig{Protocol: protocol}
				if tc.certificate {
					cfg.TLSCertFile, cfg.TLSKeyFile = certFile, keyFile
				}
				if tc.ca {
					cfg.TLSCAFile = certFile
				}
				if tc.roots {
					cfg.TLSConfig = &tls.Config{RootCAs: serverTLS.ClientCAs, MinVersion: tls.VersionTLS13}
				}
				if !tc.ca && !tc.roots {
					secretsServerRefused(t, &cfg, listenOnDefaultPort(t, port), serverTLS)
					return
				}

				var certificates atomic.Int64
				serverTLS.VerifyConnection = func(state tls.ConnectionState) error {
					certificates.Add(int64(len(state.PeerCertificates)))
					return nil
				}
				fake := serveSecretsFake(t, protocol, serverTLS, listenOnDefaultPort(t, port))
				client, err := OpenSecrets(secretsTestContext(t), &cfg)
				if err != nil {
					t.Fatalf("OpenSecrets: %v", err)
				}
				defer func() { _ = client.Close() }()
				calls := fake.taken()
				if len(calls) == 0 {
					t.Fatal("OpenSecrets answered before it had reached the server")
				}
				if protocol == ProtocolMCP && strings.HasPrefix(calls[0].method, http.MethodPost) {
					t.Errorf("the first MCP request is %q, want one on /mcp", calls[0].method)
				}
				if got := certificates.Load() > 0; got != tc.certificate {
					t.Errorf("a client certificate is presented: %v, want %v", got, tc.certificate)
				}
			})
		}
	}
}

// secretsServerRefused fails the test unless OpenSecrets dials listener with
// TLS alone and refuses the certificate of serverTLS.
func secretsServerRefused(t *testing.T, cfg *BackendConfig, listener net.Listener, serverTLS *tls.Config) {
	t.Helper()
	handshakes := secretsHandshakes(t, listener, serverTLS)
	// The gRPC client dials again until its context ends.
	ctx, cancel := context.WithTimeout(secretsTestContext(t), 5*time.Second)
	defer cancel()
	if client, err := OpenSecrets(ctx, cfg); err == nil || client != nil {
		t.Errorf("OpenSecrets = %v, %v; want an error and no client", client, err)
	}
	refused := 0
	for _, err := range handshakes() {
		var plaintext tls.RecordHeaderError
		switch {
		case err == nil:
			t.Error("the client accepted a server the system does not trust")
		case errors.As(err, &plaintext):
			t.Errorf("the empty address is dialled without TLS: %v", err)
		case strings.Contains(err.Error(), "remote error: tls:") && strings.Contains(err.Error(), "certificate"):
			refused++ // the client's alert about the server's certificate
		}
	}
	if refused == 0 {
		t.Error("the client never refused the server's certificate")
	}
}

func TestOpenSecrets_IncompleteTLSMaterial(t *testing.T) {
	certFile, keyFile, _ := secretsTLSPair(t)
	missing := filepath.Join(t.TempDir(), "missing.pem")
	for _, protocol := range []Protocol{ProtocolREST, ProtocolGRPC, ProtocolUnix, ProtocolMCP} {
		for _, tc := range []struct {
			name    string
			cfg     BackendConfig
			missing string
		}{
			{"certificate_alone", BackendConfig{TLSCertFile: certFile}, "TLSKeyFile"},
			{"key_alone", BackendConfig{TLSKeyFile: keyFile}, "TLSCertFile"},
			{"certificate_beside_ca", BackendConfig{TLSCertFile: certFile, TLSCAFile: certFile, TLSEnabled: true}, "TLSKeyFile"},
			{"key_beside_tls_config", BackendConfig{TLSKeyFile: keyFile, TLSConfig: &tls.Config{MinVersion: tls.VersionTLS13}}, "TLSCertFile"},
			{"no_ca_file", BackendConfig{TLSCAFile: missing}, ""},
			{"no_certificate_file", BackendConfig{TLSCertFile: missing, TLSKeyFile: keyFile}, ""},
			{"key_as_ca", BackendConfig{TLSCAFile: keyFile}, ""},
		} {
			t.Run(string(protocol)+"_"+tc.name, func(t *testing.T) {
				cfg := tc.cfg
				cfg.Protocol, cfg.Address = protocol, undialledAddress(t)
				client, err := OpenSecrets(secretsTestContext(t), &cfg)
				if err == nil || client != nil {
					t.Fatalf("OpenSecrets = %v, %v; want an error and no client", client, err)
				}
				var incomplete *IncompleteTLSMaterialError
				if got := errors.As(err, &incomplete); got != (tc.missing != "") {
					t.Fatalf("OpenSecrets = %v, want *IncompleteTLSMaterialError: %v", err, tc.missing != "")
				}
				if incomplete != nil && incomplete.Missing != tc.missing {
					t.Errorf("Missing = %q, want %q", incomplete.Missing, tc.missing)
				}
			})
		}
	}
}
