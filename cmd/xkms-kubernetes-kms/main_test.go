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

//go:build kubernetes

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"

	apigrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/kmsplugin"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	tenantA = "tenant-a"
	tenantB = "tenant-b"
)

// xkmsd is an in-process xkmsd gRPC server that requires a client
// certificate and takes the caller's tenant from it.
type xkmsd struct {
	addr string
	dir  string
	ca   *testutil.TestCA
	svc  *xkms.XKMSService
}

// startXkmsd serves the go-xkms key service over gRPC with mutual TLS, with
// the backend "software" and any others named. The service is a process-wide
// singleton, so these tests never run in parallel.
func startXkmsd(t *testing.T, otherBackends ...string) *xkmsd {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	backends := make(map[string]xkms.Backend)
	for _, name := range append([]string{"software"}, otherBackends...) {
		be, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
		if err != nil {
			t.Fatalf("software backend: %v", err)
		}
		ks, err := xkms.New(&xkms.BackendConfig{Backend: be, CertStorage: storage.New()})
		if err != nil {
			t.Fatalf("keystore: %v", err)
		}
		backends[name] = ks
	}
	if err := xkms.Initialize(&xkms.ServiceConfig{
		Backends:       backends,
		DefaultBackend: "software",
		KeyUseAudit:    audittest.Discard{},
	}); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	svc, err := xkms.Get()
	if err != nil {
		t.Fatal(err)
	}
	versions, err := keyversion.NewStore(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("key-version store: %v", err)
	}
	svc.SetKeyVersionStore(versions)
	policies, err := policystore.New(testutil.NewMemoryDAOFactory())
	if err != nil {
		t.Fatalf("crypto policy store: %v", err)
	}
	svc.SetCryptoPolicyStore(policies)

	ca, err := testutil.GenerateTestCA()
	if err != nil {
		t.Fatalf("CA: %v", err)
	}
	serverCert, err := testutil.GenerateTestServerCert(ca, "localhost")
	if err != nil {
		t.Fatalf("server certificate: %v", err)
	}
	clientCAs := x509.NewCertPool()
	clientCAs.AppendCertsFromPEM(ca.CertPEM)

	srv, err := apigrpc.NewServer(&apigrpc.ServerConfig{
		Host: "127.0.0.1",
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{serverCert.TLSCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    clientCAs,
			MinVersion:   tls.VersionTLS13,
		},
		Authenticator:  auth.NewMTLSAuthenticator(nil),
		XKMSService:    svc,
		EnableRecovery: true,
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("gRPC server: %v", err)
	}
	go func() { _ = srv.Start() }()
	t.Cleanup(func() { _ = srv.Stop() })
	deadline := time.Now().Add(5 * time.Second)
	for srv.Port() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the gRPC server did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return &xkmsd{addr: fmt.Sprintf("localhost:%d", srv.Port()), dir: dir, ca: ca, svc: svc}
}

// credential writes a client certificate for tenant and returns the paths
// of the certificate and its key.
func (x *xkmsd) credential(t *testing.T, tenant string) (cert, key string) {
	t.Helper()
	c, err := testutil.GenerateTestTenantClientCert(x.ca, "kms-plugin-"+tenant, tenant)
	if err != nil {
		t.Fatalf("client certificate for %s: %v", tenant, err)
	}
	cert = filepath.Join(x.dir, tenant+".pem")
	key = filepath.Join(x.dir, tenant+"-key.pem")
	if err := os.WriteFile(cert, c.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(key, c.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// client returns a go-xkms client authenticated as tenant.
func (x *xkmsd) client(t *testing.T, tenant string) sdk.Client {
	t.Helper()
	cert, key := x.credential(t, tenant)
	c, err := sdk.New(&sdk.BackendConfig{
		Protocol:    sdk.ProtocolGRPC,
		Address:     x.addr,
		TLSCertFile: cert,
		TLSKeyFile:  key,
		TLSCAFile:   filepath.Join(x.dir, "ca.pem"),
	})
	if err != nil {
		t.Fatalf("client for %s: %v", tenant, err)
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatalf("connect as %s: %v", tenant, err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// newKey creates an AES-256-GCM key in the caller's tenant.
func newKey(t *testing.T, c sdk.Client, name string) {
	t.Helper()
	if _, err := c.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend:   "software",
		KeyID:     name,
		KeyType:   "symmetric",
		Algorithm: "aes256-gcm",
		KeySize:   256,
	}); err != nil {
		t.Fatalf("generate %s: %v", name, err)
	}
}

// writeConfig writes the plugin's one configuration file for tenant and
// returns its path and the socket it names.
func writeConfig(t *testing.T, x *xkmsd, tenant, encryptKey string, decryptKeys ...string) (config, socket string) {
	t.Helper()
	cert, key := x.credential(t, tenant)
	socket = filepath.Join(t.TempDir(), "kms.sock")
	var b strings.Builder
	fmt.Fprintf(&b, "server: %q\n", x.addr)
	fmt.Fprintf(&b, "tls:\n  cert: %q\n  key: %q\n  ca: %q\n", cert, key, filepath.Join(x.dir, "ca.pem"))
	fmt.Fprintf(&b, "encrypt_key: %q\n", encryptKey)
	if len(decryptKeys) > 0 {
		b.WriteString("decrypt_keys:\n")
		for _, k := range decryptKeys {
			fmt.Fprintf(&b, "  - %q\n", k)
		}
	}
	fmt.Fprintf(&b, "socket: %q\n", socket)
	config = filepath.Join(t.TempDir(), "xkms-kubernetes-kms.yaml")
	if err := os.WriteFile(config, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return config, socket
}

// startPlugin writes the plugin's one configuration file for tenant, runs
// the binary's run, and returns a KMS v2 client on its socket.
func startPlugin(t *testing.T, x *xkmsd, tenant, encryptKey string, decryptKeys ...string) kmsapi.KeyManagementServiceClient {
	t.Helper()
	config, socket := writeConfig(t, x, tenant, encryptKey, decryptKeys...)
	p := runPlugin(t, config, socket)
	t.Cleanup(func() {
		if err := p.stop(t); err != nil {
			t.Errorf("run: %v", err)
		}
	})
	return p.kms
}

// plugin is the binary's run, serving a KMS v2 socket.
type plugin struct {
	kms    kmsapi.KeyManagementServiceClient
	cancel context.CancelFunc
	done   chan error
}

// stop sends the stop signal and returns what run returned.
func (p *plugin) stop(t *testing.T) error {
	t.Helper()
	p.cancel()
	select {
	case err := <-p.done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatal("run did not return after its context was cancelled")
		return nil
	}
}

// runPlugin runs the binary's run over a configuration file and waits until
// it serves the socket the file names.
func runPlugin(t *testing.T, config, socket string) *plugin {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() { done <- run(ctx, []string{"-config", config}, &logs) }()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("run returned before serving: %v\n%s", err, logs.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the plugin socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial the plugin: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &plugin{kms: kmsapi.NewKeyManagementServiceClient(conn), cancel: cancel, done: done}
}

func rpcContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestRun_AgainstXkmsd(t *testing.T) {
	x := startXkmsd(t)
	admin := x.client(t, tenantA)
	newKey(t, admin, "cluster-kek")

	kms := startPlugin(t, x, tenantA, "cluster-kek")
	ctx := rpcContext(t)

	st, err := kms.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Healthz != kmsplugin.Healthy || st.Version != kmsplugin.APIVersion {
		t.Fatalf("Status = %q %q, want healthy %s", st.Healthz, st.Version, kmsplugin.APIVersion)
	}

	seed := []byte("0123456789abcdef0123456789abcdef")
	enc, err := kms.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "1", Plaintext: seed})
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if enc.KeyId != st.KeyId {
		t.Fatalf("Encrypt key_id %q, Status key_id %q", enc.KeyId, st.KeyId)
	}
	if len(enc.Annotations) != 0 {
		t.Fatalf("Encrypt sent annotations: %v", enc.Annotations)
	}
	if bytes.Contains(enc.Ciphertext, seed) {
		t.Fatal("the ciphertext holds the seed in clear")
	}
	dec, err := kms.Decrypt(ctx, &kmsapi.DecryptRequest{Uid: "2", Ciphertext: enc.Ciphertext, KeyId: enc.KeyId})
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	if !bytes.Equal(dec.Plaintext, seed) {
		t.Fatal("Decrypt returned other bytes than were encrypted")
	}

	// A rotation in go-xkms changes the key_id; the old seed still opens.
	if _, err := admin.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "cluster-kek"}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	st2, err := kms.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil || st2.Healthz != kmsplugin.Healthy {
		t.Fatalf("Status after rotation: %v %v", st2, err)
	}
	if st2.KeyId == st.KeyId {
		t.Fatalf("key_id %q did not change after a rotation", st2.KeyId)
	}
	enc2, err := kms.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "3", Plaintext: seed})
	if err != nil || enc2.KeyId != st2.KeyId {
		t.Fatalf("Encrypt after rotation: key_id %v, want %q: %v", enc2, st2.KeyId, err)
	}
	dec, err = kms.Decrypt(ctx, &kmsapi.DecryptRequest{Uid: "4", Ciphertext: enc.Ciphertext, KeyId: enc.KeyId})
	if err != nil || !bytes.Equal(dec.Plaintext, seed) {
		t.Fatalf("Decrypt of the seed sealed before the rotation: %v", err)
	}
}

func TestRun_OtherTenantsKeyNotFound(t *testing.T) {
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "cluster-kek")
	newKey(t, x.client(t, tenantB), "b-kek")

	a := startPlugin(t, x, tenantA, "cluster-kek")
	ctx := rpcContext(t)
	seed := []byte("0123456789abcdef0123456789abcdef")
	sealedA, err := a.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "1", Plaintext: seed})
	if err != nil {
		t.Fatalf("tenant A Encrypt: %v", err)
	}

	// Tenant B's plugin names tenant A's key, listed to decrypt too: go-xkms
	// answers as if the key did not exist.
	b := startPlugin(t, x, tenantB, "cluster-kek")
	st, err := b.Status(ctx, &kmsapi.StatusRequest{})
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if st.Healthz == kmsplugin.Healthy {
		t.Fatal("tenant B's plugin is healthy on tenant A's key")
	}
	if !isNotFound(st.Healthz) {
		t.Fatalf("Status healthz %q, want key not found", st.Healthz)
	}
	if _, err := b.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "2", Plaintext: seed}); err == nil || !isNotFound(err.Error()) {
		t.Fatalf("tenant B Encrypt under tenant A's key: %v, want key not found", err)
	}
	dec, err := b.Decrypt(ctx, &kmsapi.DecryptRequest{Uid: "3", Ciphertext: sealedA.Ciphertext, KeyId: sealedA.KeyId})
	if err == nil {
		t.Fatalf("tenant B decrypted tenant A's seed (%d bytes)", len(dec.Plaintext))
	}
	if !isNotFound(err.Error()) {
		t.Fatalf("tenant B Decrypt of tenant A's seed: %v, want key not found", err)
	}

	// The same plugin and certificate reach tenant B's own key, so the
	// refusal above is the tenant boundary, not a failed login.
	own := startPlugin(t, x, tenantB, "b-kek")
	if st, err := own.Status(ctx, &kmsapi.StatusRequest{}); err != nil || st.Healthz != kmsplugin.Healthy {
		t.Fatalf("tenant B's plugin on its own key: %v %v", st, err)
	}
}

// TestRun_NoStoredRecordFlags: the binary only serves the socket; it has
// no stored-record check, which no SPEC row names.
func TestRun_NoStoredRecordFlags(t *testing.T) {
	for _, flag := range []string{"-check-stored", "-want-key-id", "-provider"} {
		var out bytes.Buffer
		err := run(context.Background(), []string{"-config", "/nonexistent/config.yaml", flag, "x"}, &out)
		if err == nil || !strings.Contains(err.Error(), "flag provided but not defined: "+flag) {
			t.Errorf("run %s = %v; want the flag refused as undefined", flag, err)
		}
	}
}

// Discovery gives the plugin's certificate, over gRPC, the algorithms its
// own tenant may use for a stored secret, and Status follows them.
func TestRun_StatusFollowsThePolicyOfTheCertificatesTenant(t *testing.T) {
	x := startXkmsd(t)
	a, b := x.client(t, tenantA), x.client(t, tenantB)
	newKey(t, a, "a-kek")
	newKey(t, b, "b-kek")
	pluginA, pluginB := startPlugin(t, x, tenantA, "a-kek"), startPlugin(t, x, tenantB, "b-kek")
	ctx := rpcContext(t)
	aes, chacha := string(types.AEADAES256GCM), string(types.AEADChaCha20Poly1305)

	storedSecret := func(c sdk.Client, tenant string) []string {
		t.Helper()
		resp, err := c.Algorithms(ctx)
		if err != nil {
			t.Fatalf("Algorithms as %s: %v", tenant, err)
		}
		if resp.Allowed == nil || resp.Allowed.Tenant != tenant {
			t.Fatalf("Algorithms as %s gave the allowed set %+v, want that tenant's", tenant, resp.Allowed)
		}
		i := slices.IndexFunc(resp.Allowed.Uses, func(u types.AllowedUse) bool { return u.Use == string(cryptoagility.UseStoredSecret) })
		if i < 0 {
			t.Fatalf("Algorithms as %s lists no stored-secret use", tenant)
		}
		return resp.Allowed.Uses[i].Allowed
	}
	healthz := func(kms kmsapi.KeyManagementServiceClient) string {
		t.Helper()
		st, err := kms.Status(ctx, &kmsapi.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		return st.Healthz
	}

	if got := storedSecret(a, tenantA); !slices.Contains(got, aes) {
		t.Fatalf("stored-secret set with no policy = %v, want %s in it", got, aes)
	}
	if got := healthz(pluginA); got != kmsplugin.Healthy {
		t.Fatalf("Status with no policy = %q, want healthy", got)
	}

	admin := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin@" + tenantA, TenantID: tenantA, Roles: []string{"admin"}})
	if _, err := x.svc.CryptoPolicySet(admin, &transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeTenant,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
			{Use: string(cryptoagility.UseStoredSecret), Allowed: []string{chacha}},
		}},
	}); err != nil {
		t.Fatalf("set tenant A's policy: %v", err)
	}

	if got := storedSecret(a, tenantA); !slices.Equal(got, []string{chacha}) {
		t.Fatalf("tenant A's stored-secret set = %v, want only %s", got, chacha)
	}
	if got := healthz(pluginA); !strings.Contains(got, kmsplugin.ErrAlgorithmNotAllowed.Error()) {
		t.Fatalf("Status outside the policy = %q, want %v", got, kmsplugin.ErrAlgorithmNotAllowed)
	}
	if _, err := pluginA.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "1", Plaintext: []byte("seed")}); err == nil {
		t.Fatal("Encrypt succeeded outside the policy")
	}
	if got := storedSecret(b, tenantB); !slices.Contains(got, aes) {
		t.Fatalf("tenant B's stored-secret set = %v, want %s in it", got, aes)
	}
	if got := healthz(pluginB); got != kmsplugin.Healthy {
		t.Fatalf("tenant B's Status under tenant A's policy = %q, want healthy", got)
	}
}

// validConfig is a configuration loadConfig accepts.
const validConfig = `server: "localhost:1"
tls:
  cert: "client.pem"
  key: "client-key.pem"
  ca: "ca.pem"
encrypt_key: "cluster-kek"
socket: "/run/kms.sock"
`

func TestLoadConfig_Refusals(t *testing.T) {
	load := func(t *testing.T, content string) (*Config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(path)
	}

	for name, tc := range map[string]struct {
		extra string
		want  time.Duration
	}{
		"no timeout":          {"", defaultTimeout},
		"a timeout":           {"timeout: \"3s\"\n", 3 * time.Second},
		"a document end mark": {"...\n", defaultTimeout},
	} {
		cfg, err := load(t, validConfig+tc.extra)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if cfg.timeout != tc.want {
			t.Errorf("%s: timeout = %s, want %s", name, cfg.timeout, tc.want)
		}
	}

	for name, tc := range map[string]struct{ content, want string }{
		"an unknown field":               {validConfig + "tennant: \"a\"\n", "field tennant not found"},
		"a second document":              {validConfig + "---\ntimeout: \"3s\"\n", "more than one YAML document"},
		"a second document of no fields": {validConfig + "---\n", "more than one YAML document"},
		"a broken second document":       {validConfig + "---\n\t: [\n", "yaml:"},
		"a zero timeout":                 {validConfig + "timeout: \"0s\"\n", "not a positive duration"},
		"a negative timeout":             {validConfig + "timeout: \"-1s\"\n", "not a positive duration"},
		"a timeout without a unit":       {validConfig + "timeout: \"10\"\n", "missing unit"},
		"no key":                         {strings.Replace(validConfig, "encrypt_key: \"cluster-kek\"\n", "", 1), "encrypt_key is required"},
		"an empty file":                  {"", "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, tc.content); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("loadConfig = %v, want a refusal with %q", err, tc.want)
			}
		})
	}

	t.Run("no backend where the server has several", func(t *testing.T) {
		x := startXkmsd(t, "software-2")
		newKey(t, x.client(t, tenantA), "cluster-kek")
		config, socket := writeConfig(t, x, tenantA, "cluster-kek")
		err := run(rpcContext(t), []string{"-config", config}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "backend is required: go-xkms has 2 backends") {
			t.Fatalf("run = %v, want the missing backend refused", err)
		}
		if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("stat of the socket = %v, want none", err)
		}
	})
}

// slowLink is a TCP link to xkmsd that can hold back what the plugin sends.
type slowLink struct {
	addr string

	mu   sync.Mutex
	gate chan struct{} // nil while open, closed to let held bytes go
	held chan struct{} // receives once bytes are held back
}

func newSlowLink(t *testing.T, to string) *slowLink {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	s := &slowLink{addr: "localhost:" + port, held: make(chan struct{}, 1)}
	t.Cleanup(func() { _ = l.Close(); s.release() })
	go func() {
		for {
			in, err := l.Accept()
			if err != nil {
				return
			}
			go s.serve(in, to)
		}
	}()
	return s
}

func (s *slowLink) serve(in net.Conn, to string) {
	defer func() { _ = in.Close() }()
	out, err := net.Dial("tcp", to)
	if err != nil {
		return
	}
	go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
	defer func() { _ = out.Close() }()
	buf := make([]byte, 32<<10)
	for {
		n, err := in.Read(buf)
		if err != nil {
			return
		}
		s.mu.Lock()
		gate := s.gate
		s.mu.Unlock()
		if gate != nil {
			select {
			case s.held <- struct{}{}:
			default:
			}
			<-gate
		}
		if _, err := out.Write(buf[:n]); err != nil {
			return
		}
	}
}

// hold holds back every byte from now on; release lets them go.
func (s *slowLink) hold() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.gate = make(chan struct{})
}

func (s *slowLink) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.gate != nil {
		close(s.gate)
		s.gate = nil
	}
}

// startSlowPlugin runs a plugin that reaches xkmsd over a slowLink, with
// the given timeout, and has it encrypt once so its connection is up.
func startSlowPlugin(t *testing.T, timeout string) (p *plugin, link *slowLink, socket string) {
	t.Helper()
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "cluster-kek")
	link = newSlowLink(t, x.addr)
	x.addr = link.addr
	config, socket := writeConfig(t, x, tenantA, "cluster-kek")
	b, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, append(b, "timeout: "+timeout+"\n"...), 0o600); err != nil {
		t.Fatal(err)
	}
	p = runPlugin(t, config, socket)
	if _, err := p.kms.Encrypt(rpcContext(t), &kmsapi.EncryptRequest{Uid: "0", Plaintext: []byte("seed")}); err != nil {
		t.Fatalf("Encrypt over the open link: %v", err)
	}
	return p, link, socket
}

// A stop during a slow call waits for it, longer than the grace alone when
// the call's own timeout allows it. Then run returns and the socket is gone.
func TestRun_StopWaitsForCall(t *testing.T) {
	p, link, socket := startSlowPlugin(t, "15s")

	link.hold()
	answered := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := p.kms.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "1", Plaintext: []byte("seed")})
		answered <- err
	}()
	select {
	case <-link.held:
	case err := <-answered:
		t.Fatalf("the call ended while its request was held back: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("the call sent go-xkms nothing")
	}

	p.cancel()
	select {
	case err := <-p.done:
		t.Fatalf("run returned (%v) with a call in flight", err)
	case err := <-answered:
		t.Fatalf("the stop cut the call off: %v", err)
	case <-time.After(shutdownGrace + 500*time.Millisecond):
	}
	link.release()
	if err := <-answered; err != nil {
		t.Fatalf("the call in flight at the stop failed: %v", err)
	}
	if err := p.stop(t); err != nil {
		t.Fatalf("run: %v", err)
	}
	if _, err := os.Stat(socket); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stat of the socket after the stop = %v, want it gone", err)
	}
}

// The configured timeout ends a call go-xkms does not answer.
func TestRun_TimeoutBoundsACall(t *testing.T) {
	p, link, _ := startSlowPlugin(t, "3s")
	link.hold()
	if _, err := p.kms.Encrypt(rpcContext(t), &kmsapi.EncryptRequest{Uid: "1", Plaintext: []byte("seed")}); err == nil {
		t.Fatal("Encrypt succeeded with its request held back")
	} else if !strings.Contains(err.Error(), "kmsplugin: encrypt under") {
		t.Fatalf("Encrypt = %v, want the plugin's own timeout, not the caller's", err)
	}
	link.release()
	if err := p.stop(t); err != nil {
		t.Fatalf("run: %v", err)
	}
}

// isNotFound reports whether msg says the key was not found.
func isNotFound(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "not found") || strings.Contains(m, "notfound")
}
