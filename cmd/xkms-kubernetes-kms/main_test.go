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

	// policies is the crypto-policy store the server enforces.
	policies *policystore.Store
}

// startXkmsd serves the go-xkms key service over gRPC with mutual TLS. The
// service is a process-wide singleton, so these tests never run in parallel.
// It has the backend "software" and one more for each further name.
func startXkmsd(t *testing.T, further ...string) *xkmsd {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	backends := make(map[string]xkms.Backend, 1+len(further))
	for _, name := range append([]string{"software"}, further...) {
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
		t.Fatalf("crypto-policy store: %v", err)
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
	return &xkmsd{addr: fmt.Sprintf("localhost:%d", srv.Port()), dir: dir, ca: ca, policies: policies}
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
	return runPlugin(t, config, socket).kms
}

// runningPlugin is the binary's run on one configuration.
type runningPlugin struct {
	kms  kmsapi.KeyManagementServiceClient
	stop context.CancelFunc

	// exited is closed when run has returned err.
	exited chan struct{}
	err    error
}

// runPlugin runs the binary's run on the configuration and returns it once
// it serves the socket.
func runPlugin(t *testing.T, config, socket string) *runningPlugin {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	p := &runningPlugin{stop: cancel, exited: make(chan struct{})}
	var logs bytes.Buffer
	go func() {
		defer close(p.exited)
		p.err = run(ctx, []string{"-config", config}, &logs)
	}()
	t.Cleanup(func() {
		cancel()
		select {
		case <-p.exited:
			if p.err != nil {
				t.Errorf("run: %v", p.err)
			}
		case <-time.After(20 * time.Second):
			t.Error("run did not return after its context was cancelled")
		}
	})

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(socket); err == nil {
			break
		}
		select {
		case <-p.exited:
			t.Fatalf("run returned before serving: %v\n%s", p.err, logs.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the plugin socket did not appear\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial the plugin: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	p.kms = kmsapi.NewKeyManagementServiceClient(conn)
	return p
}

// addToConfig appends lines to a configuration file.
func addToConfig(t *testing.T, config, lines string) {
	t.Helper()
	b, err := os.ReadFile(config)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(config, append(b, lines...), 0o600); err != nil {
		t.Fatal(err)
	}
}

// slowLink is a TCP link to xkmsd that can be held: while it is, nothing
// passes, as on a network that lost its way.
type slowLink struct {
	addr string

	// mu guards the fields below.
	mu sync.Mutex

	// turn tells of every change of held and writing.
	turn *sync.Cond

	// held is set while nothing may pass, writing is how many writes are
	// under way, and waiting is how many chunks have met the held link and
	// stay there until the release.
	held    bool
	writing int
	waiting int

	// missing is how many more bytes from the plugin the held link must meet
	// before it closes reached, which is nil when nobody waits.
	missing int
	reached chan struct{}
}

func newSlowLink(t *testing.T, target string) *slowLink {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })
	s := &slowLink{addr: fmt.Sprintf("localhost:%d", l.Addr().(*net.TCPAddr).Port)}
	s.turn = sync.NewCond(&s.mu)
	go func() {
		for {
			near, err := l.Accept()
			if err != nil {
				return
			}
			far, err := net.Dial("tcp", target)
			if err != nil {
				_ = near.Close()
				continue
			}
			go s.pass(far, near, s.count)
			go s.pass(near, far, func(int) {})
		}
	}()
	return s
}

// pass copies src to dst until either closes. It reads on while the link is
// held, so read is called for all bytes that src sent, passed or not.
func (s *slowLink) pass(dst, src net.Conn, read func(n int)) {
	chunks := make(chan []byte, 64)
	go func() {
		defer close(chunks)
		for {
			buf := make([]byte, 32<<10)
			n, err := src.Read(buf)
			if err != nil {
				return
			}
			read(n)
			chunks <- buf[:n]
		}
	}()
	for chunk := range chunks {
		s.enter()
		_, err := dst.Write(chunk)
		s.leave()
		if err != nil {
			break
		}
	}
	_ = dst.Close()
	_ = src.Close()
	// Let the reader end if it still has a chunk to hand over.
	for range chunks {
	}
}

// enter waits until the link is not held and starts a write. It lets go of mu
// only inside Wait, so whoever reads waiting under mu sees a chunk that the
// hold stops, never one on its way past it.
func (s *slowLink) enter() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.waiting++
	for s.held {
		s.turn.Wait()
	}
	s.waiting--
	s.writing++
}

// leave ends a write.
func (s *slowLink) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writing--
	s.turn.Broadcast()
}

// count notes n bytes from the plugin.
func (s *slowLink) count(n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reached == nil {
		return
	}
	if s.missing -= n; s.missing <= 0 {
		close(s.reached)
		s.reached = nil
	}
}

// hold stops the link. reached is closed when the held link has met size
// bytes from the plugin. The connection has traffic of its own, such as
// window updates and ping answers of earlier calls, so size must be more than
// that traffic: the plaintext of a call is. release lets the link pass again;
// the end of the test calls it too.
func (s *slowLink) hold(t *testing.T, size int) (reached <-chan struct{}, release func()) {
	t.Helper()
	release = sync.OnceFunc(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		s.held = false
		s.turn.Broadcast()
	})
	met := make(chan struct{})
	s.mu.Lock()
	defer s.mu.Unlock()
	for s.held {
		s.turn.Wait()
	}
	s.held = true
	t.Cleanup(release)
	// A write that began before the hold ends before hold returns.
	for s.writing > 0 {
		s.turn.Wait()
	}
	s.missing, s.reached = size, met
	return met, release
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

func TestLoadConfig_Refusals(t *testing.T) {
	const valid = `server: "localhost:9443"
tls:
  cert: "/etc/xkms/client.pem"
  key: "/etc/xkms/client-key.pem"
  ca: "/etc/xkms/ca.pem"
encrypt_key: "cluster-kek"
socket: "/run/xkms/kms.sock"
`
	load := func(t *testing.T, content string) (*Config, error) {
		t.Helper()
		path := filepath.Join(t.TempDir(), "config.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(path)
	}

	cfg, err := load(t, valid)
	if err != nil || cfg.timeout != defaultTimeout {
		t.Fatalf("a valid file = %+v, %v; want it loaded with the default timeout", cfg, err)
	}
	cfg, err = load(t, valid+"timeout: 3s\n")
	if err != nil || cfg.timeout != 3*time.Second {
		t.Fatalf("a file with a timeout = %+v, %v; want 3s", cfg, err)
	}
	if _, err = load(t, valid+"...\n"); err != nil {
		t.Fatalf("a file with a document end mark: %v; want it loaded", err)
	}

	for name, c := range map[string]struct{ content, want string }{
		"unknown field":          {valid + "encrypt_keys: x\n", "encrypt_keys"},
		"unknown nested field":   {strings.Replace(valid, "  ca:", "  insecure: true\n  ca:", 1), "insecure"},
		"second document":        {valid + "---\ndecrypt_keys: [old-kek]\n", "more than one YAML document"},
		"broken second document": {valid + "---\n{\n", "after the first YAML document: yaml:"},
		"zero timeout":           {valid + "timeout: 0s\n", "timeout"},
		"negative timeout":       {valid + "timeout: -1s\n", "timeout"},
		"timeout without unit":   {valid + "timeout: 10\n", "timeout"},
		"no key":                 {strings.Replace(valid, "encrypt_key: \"cluster-kek\"\n", "", 1), "encrypt_key is required"},
		"empty key":              {strings.Replace(valid, "\"cluster-kek\"", "\"\"", 1), "encrypt_key is required"},
		"empty second document":  {valid + "---\n", "more than one YAML document"},
		"empty file":             {"", "EOF"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := load(t, c.content); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("loadConfig = %v, want a refusal that says %q", err, c.want)
			}
		})
	}

	// Only the server knows its backends, so this refusal comes at the start.
	t.Run("no backend where the server has several", func(t *testing.T) {
		x := startXkmsd(t, "second")
		config, socket := writeConfig(t, x, tenantA, "cluster-kek")
		err := run(rpcContext(t), []string{"-config", config}, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "backend is required") {
			t.Fatalf("run = %v, want the missing backend refused", err)
		}
		if _, err := os.Stat(socket); !os.IsNotExist(err) {
			t.Fatalf("the refused plugin left its socket: %v", err)
		}
	})
}

// A stop during a slow call lets the call end; then run returns and the
// socket is gone.
func TestRun_StopWaitsForCall(t *testing.T) {
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "cluster-kek")
	// Far more bytes than the connection sends without a call, so a held link
	// that met as many has met the call.
	plaintext := bytes.Repeat([]byte("0123456789abcdef"), 32)

	// start runs a plugin behind a link and holds one Encrypt on it.
	start := func(t *testing.T, timeout string) (p *runningPlugin, socket string, release func(), result chan error) {
		t.Helper()
		link := newSlowLink(t, x.addr)
		behind := *x
		behind.addr = link.addr
		config, socket := writeConfig(t, &behind, tenantA, "cluster-kek")
		addToConfig(t, config, "timeout: "+timeout+"\n")
		p = runPlugin(t, config, socket)
		if st, err := p.kms.Status(rpcContext(t), &kmsapi.StatusRequest{}); err != nil || st.Healthz != kmsplugin.Healthy {
			t.Fatalf("Status before the link is held: %v %v", st, err)
		}
		reached, release := link.hold(t, len(plaintext))
		result = make(chan error, 1)
		ctx := rpcContext(t)
		go func() {
			_, err := p.kms.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "1", Plaintext: plaintext})
			result <- err
		}()
		select {
		case <-reached:
		case <-time.After(5 * time.Second):
			t.Fatal("the call did not reach the held link")
		}
		return p, socket, release, result
	}
	wantExit := func(t *testing.T, p *runningPlugin, socket string) {
		t.Helper()
		select {
		case <-p.exited:
		case <-time.After(5 * time.Second):
			t.Fatal("run did not return after its last call ended")
		}
		if p.err != nil {
			t.Fatalf("run: %v", p.err)
		}
		if _, err := os.Stat(socket); !os.IsNotExist(err) {
			t.Fatalf("the socket is still there: %v", err)
		}
	}

	t.Run("the call ends well", func(t *testing.T) {
		p, socket, release, result := start(t, "8s")
		p.stop()
		select {
		case <-p.exited:
			t.Fatalf("run returned during a call: %v", p.err)
		case err := <-result:
			t.Fatalf("the stop ended the call: %v", err)
		case <-time.After(2 * shutdownGrace):
		}
		release()
		if err := <-result; err != nil {
			t.Fatalf("the call in flight at the stop: %v", err)
		}
		wantExit(t, p, socket)
	})

	t.Run("the call ends at the timeout", func(t *testing.T) {
		p, socket, _, result := start(t, "1s")
		p.stop()
		select {
		case err := <-result:
			if err == nil {
				t.Fatal("a call over a held link succeeded")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the configured timeout did not end the call")
		}
		wantExit(t, p, socket)
	})
}

// A held link closes reached at the byte that completes the size and at none
// before it, so traffic below the size is never taken for the call.
func TestSlowLink_ReachedAtTheThreshold(t *testing.T) {
	const wait = 5 * time.Second
	target, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = target.Close() })
	if err := target.(*net.TCPListener).SetDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set the accept deadline: %v", err)
	}

	link := newSlowLink(t, target.Addr().String())
	near, err := net.Dial("tcp", link.addr)
	if err != nil {
		t.Fatalf("dial the link: %v", err)
	}
	t.Cleanup(func() { _ = near.Close() })
	far, err := target.Accept()
	if err != nil {
		t.Fatalf("the link did not dial its target: %v", err)
	}
	t.Cleanup(func() { _ = far.Close() })

	sent := bytes.Repeat([]byte("0123456789abcdef"), 4)
	below := len(sent) - 1
	reached, release := link.hold(t, len(sent))

	if _, err := near.Write(sent[:below]); err != nil {
		t.Fatalf("write below the threshold: %v", err)
	}
	// Until the link has counted these bytes, an open reached proves nothing.
	missing := func() int {
		link.mu.Lock()
		defer link.mu.Unlock()
		return link.missing
	}
	for deadline := time.Now().Add(wait); missing() != len(sent)-below; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the link misses %d bytes, want %d", missing(), len(sent)-below)
		}
	}
	select {
	case <-reached:
		t.Fatalf("reached closed after %d of %d bytes", below, len(sent))
	default:
	}

	if _, err := near.Write(sent[below:]); err != nil {
		t.Fatalf("write up to the threshold: %v", err)
	}
	select {
	case <-reached:
	case <-time.After(wait):
		t.Fatalf("reached is still open after %d bytes", len(sent))
	}

	// The link closes reached before it forwards the last bytes, so a silent
	// target proves nothing until the hold has stopped the forwarding. Chunks
	// pass in order: with one waiting, all behind it wait too, and any that
	// leaked before it is written already.
	waiting := func() int {
		link.mu.Lock()
		defer link.mu.Unlock()
		return link.waiting
	}
	for deadline := time.Now().Add(wait); waiting() == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the held link did not stop the bytes it met")
		}
	}
	got := make([]byte, len(sent))
	if err := far.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
		t.Fatalf("set the read deadline: %v", err)
	}
	if n, err := far.Read(got); !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("the target read %d bytes over a held link: %v", n, err)
	}

	release()
	if err := far.SetReadDeadline(time.Now().Add(wait)); err != nil {
		t.Fatalf("set the read deadline: %v", err)
	}
	if n, err := io.ReadFull(far, got); err != nil {
		t.Fatalf("the target read %d of %d bytes after the release: %v", n, len(sent), err)
	}
	if !bytes.Equal(got, sent) {
		t.Fatalf("the target read %q, want %q", got, sent)
	}
}

// The configured timeout ends a call go-xkms does not answer while the plugin
// keeps running: no stop closes the connection for it.
func TestRun_TimeoutBoundsACall(t *testing.T) {
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "cluster-kek")
	link := newSlowLink(t, x.addr)
	behind := *x
	behind.addr = link.addr
	config, socket := writeConfig(t, &behind, tenantA, "cluster-kek")
	addToConfig(t, config, "timeout: 2s\n")
	p := runPlugin(t, config, socket)
	if st, err := p.kms.Status(rpcContext(t), &kmsapi.StatusRequest{}); err != nil || st.Healthz != kmsplugin.Healthy {
		t.Fatalf("Status before the link is held: %v %v", st, err)
	}

	plaintext := []byte("seed")
	link.hold(t, len(plaintext))
	_, err := p.kms.Encrypt(rpcContext(t), &kmsapi.EncryptRequest{Uid: "1", Plaintext: plaintext})
	if err == nil {
		t.Fatal("a call over a held link succeeded")
	}
	// The caller's own deadline would end the call without the plugin's text.
	if !strings.Contains(err.Error(), "kmsplugin: encrypt under") {
		t.Fatalf("Encrypt = %v, want the plugin's timeout, not the caller's", err)
	}
}

// A policy set while the plugins run makes the plugin of that tenant
// unhealthy, although its key version was proven before, and leaves the
// plugin of another tenant healthy.
func TestRun_StatusFollowsThePolicyOfTheCertificatesTenant(t *testing.T) {
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "a-kek")
	newKey(t, x.client(t, tenantB), "b-kek")
	pluginA := startPlugin(t, x, tenantA, "a-kek")
	pluginB := startPlugin(t, x, tenantB, "b-kek")
	ctx := rpcContext(t)
	healthz := func(kms kmsapi.KeyManagementServiceClient) string {
		t.Helper()
		st, err := kms.Status(ctx, &kmsapi.StatusRequest{})
		if err != nil {
			t.Fatalf("Status: %v", err)
		}
		return st.Healthz
	}
	if a, b := healthz(pluginA), healthz(pluginB); a != kmsplugin.Healthy || b != kmsplugin.Healthy {
		t.Fatalf("Status with no policy = %q and %q, want both healthy", a, b)
	}

	// Set through the service: a write to its store alone leaves the policies
	// it has cached for key calls in force.
	svc, err := xkms.Get()
	if err != nil {
		t.Fatal(err)
	}
	admin := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin@" + tenantA, TenantID: tenantA, Roles: []string{"admin"}})
	if _, err := svc.CryptoPolicySet(admin, &transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeTenant,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{
			{Use: string(cryptoagility.UseStoredSecret), Allowed: []string{string(types.AEADChaCha20Poly1305)}},
		}},
	}); err != nil {
		t.Fatalf("set the policy of %s: %v", tenantA, err)
	}
	if got := healthz(pluginA); !strings.Contains(got, "crypto policy does not allow") {
		t.Fatalf("Status outside the policy = %q, want it to name the policy", got)
	}
	if _, err := pluginA.Encrypt(ctx, &kmsapi.EncryptRequest{Uid: "1", Plaintext: []byte("seed")}); err == nil {
		t.Fatal("Encrypt succeeded outside the policy")
	}
	if got := healthz(pluginB); got != kmsplugin.Healthy {
		t.Fatalf("tenant B's Status under tenant A's policy = %q, want healthy", got)
	}
}

// The discovery verb gives the plugin's client certificate the allowed set
// of its own tenant over gRPC, and Status follows it.
func TestRun_AllowedSetOfTheClientCertificate(t *testing.T) {
	x := startXkmsd(t)
	allowed := map[string]types.AEADAlgorithm{tenantA: types.AEADAES256GCM, tenantB: types.AEADChaCha20Poly1305}
	for tenant, name := range allowed {
		// AES-256-GCM in both tenants, before a policy refuses to create it.
		newKey(t, x.client(t, tenant), "cluster-kek")
		if _, err := x.policies.PutTenant(context.Background(), tenant, 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
			{Use: cryptoagility.UseStoredSecret, Allowed: []cryptoagility.Name{cryptoagility.Name(name)}},
		}}); err != nil {
			t.Fatalf("policy of %s: %v", tenant, err)
		}
	}
	for tenant, name := range allowed {
		c := x.client(t, tenant)
		resp, err := c.Algorithms(rpcContext(t))
		if err != nil {
			t.Fatalf("Algorithms as %s: %v", tenant, err)
		}
		if resp.Allowed == nil || resp.Allowed.Tenant != tenant {
			t.Fatalf("Algorithms as %s: allowed set %+v, want that tenant's", tenant, resp.Allowed)
		}
		i := slices.IndexFunc(resp.Allowed.Uses, func(u types.AllowedUse) bool {
			return u.Use == string(cryptoagility.UseStoredSecret)
		})
		if i < 0 || !slices.Equal(resp.Allowed.Uses[i].Allowed, []string{string(name)}) {
			t.Fatalf("Algorithms as %s: uses %+v, want only %s for stored secrets", tenant, resp.Allowed.Uses, name)
		}

		st, err := startPlugin(t, x, tenant, "cluster-kek").Status(rpcContext(t), &kmsapi.StatusRequest{})
		if err != nil {
			t.Fatalf("Status as %s: %v", tenant, err)
		}
		if healthy := st.Healthz == kmsplugin.Healthy; healthy != (name == types.AEADAES256GCM) {
			t.Fatalf("Status as %s, which allows only %s: %q", tenant, name, st.Healthz)
		}
	}
}

// isNotFound reports whether msg says the key was not found.
func isNotFound(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "not found") || strings.Contains(m, "notfound")
}
