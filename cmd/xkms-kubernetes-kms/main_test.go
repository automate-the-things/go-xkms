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
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	kmsapi "k8s.io/kms/apis/v2"

	apigrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/kmsplugin"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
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
}

// startXkmsd serves the go-xkms key service over gRPC with mutual TLS. The
// service is a process-wide singleton, so these tests never run in parallel.
func startXkmsd(t *testing.T) *xkmsd {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	be, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	if err != nil {
		t.Fatalf("software backend: %v", err)
	}
	ks, err := xkms.New(&xkms.BackendConfig{Backend: be, CertStorage: storage.New()})
	if err != nil {
		t.Fatalf("keystore: %v", err)
	}
	if err := xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"software": ks},
		DefaultBackend: "software",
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
	return &xkmsd{addr: fmt.Sprintf("localhost:%d", srv.Port()), dir: dir, ca: ca}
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

// startPlugin writes the plugin's one configuration file for tenant, runs
// the binary's run, and returns a KMS v2 client on its socket.
func startPlugin(t *testing.T, x *xkmsd, tenant, encryptKey string, decryptKeys ...string) kmsapi.KeyManagementServiceClient {
	t.Helper()
	cert, key := x.credential(t, tenant)
	socket := filepath.Join(t.TempDir(), "kms.sock")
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
	config := filepath.Join(t.TempDir(), "xkms-kubernetes-kms.yaml")
	if err := os.WriteFile(config, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var logs bytes.Buffer
	go func() { done <- run(ctx, []string{"-config", config}, &logs) }()
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("run: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Error("run did not return after its context was cancelled")
		}
	})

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
			t.Fatalf("the plugin socket did not appear\n%s", logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial the plugin: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return kmsapi.NewKeyManagementServiceClient(conn)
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

// isNotFound reports whether msg says the key was not found.
func isNotFound(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "not found") || strings.Contains(m, "notfound")
}

// TestLoadConfig_OnlyDocumentedKeys holds the configuration to what
// docs/plans/3071.md names: the server address, the certificate, the
// backend, the key names and the socket path. Any other key, a timeout
// among them, is refused.
func TestLoadConfig_OnlyDocumentedKeys(t *testing.T) {
	base := "server: \"127.0.0.1:1\"\ntls:\n  cert: c.pem\n  key: k.pem\n  ca: ca.pem\nencrypt_key: kek\ndecrypt_keys: [old]\nsocket: /tmp/kms.sock\n"
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "c.yaml")
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, ok := range []string{"", "backend: software\n"} {
		if _, err := loadConfig(write(base + ok)); err != nil {
			t.Fatalf("the documented configuration with %q: %v", ok, err)
		}
	}
	for _, extra := range []string{"timeout: 5s\n", "call_timeout: 5s\n"} {
		if _, err := loadConfig(write(base + extra)); err == nil {
			t.Errorf("loadConfig accepted %q", extra)
		}
	}
}
