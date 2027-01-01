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
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	apigrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

const (
	tenantA = "tenant-a"
	tenantB = "tenant-b"
)

// The two policy keys of the configuration file.
var policyKeys = []string{"operator_policy", "tenant_policy"}

// The API server's accepted token algorithms. Tokens are verified by
// go-jose, a JWT library that shares no code with this repository's signer.
var apiServerAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.ES384, jose.ES512}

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
		// Without an audit destination go-xkms refuses every key use.
		KeyUseAudit: audittest.Discard{},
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
	c, err := testutil.GenerateTestTenantClientCert(x.ca, "token-signer-"+tenant, tenant)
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

// newKey creates an ECDSA P-256 signing key in the caller's tenant.
func newKey(t *testing.T, c sdk.Client, name string) {
	t.Helper()
	if _, err := c.GenerateKey(context.Background(), &transport.GenerateKeyRequest{
		Backend:   "software",
		KeyID:     name,
		KeyType:   "ECDSA",
		Algorithm: "ECDSA",
		Curve:     "P-256",
	}); err != nil {
		t.Fatalf("generate %s: %v", name, err)
	}
}

// writeConfig writes the signer's one configuration file for tenant and
// returns its path and the socket path it names. Each of extra is one more
// line of the file.
func writeConfig(t *testing.T, x *xkmsd, tenant, key string, extra ...string) (config, sock string) {
	t.Helper()
	cert, certKey := x.credential(t, tenant)
	sock = filepath.Join(t.TempDir(), "signer.sock")
	var b strings.Builder
	fmt.Fprintf(&b, "server: %q\n", x.addr)
	fmt.Fprintf(&b, "tls:\n  cert: %q\n  key: %q\n  ca: %q\n", cert, certKey, filepath.Join(x.dir, "ca.pem"))
	fmt.Fprintf(&b, "key: %q\n", key)
	b.WriteString("max_token_lifetime: 24h\n")
	fmt.Fprintf(&b, "socket: %q\n", sock)
	for _, line := range extra {
		b.WriteString(line + "\n")
	}
	config = filepath.Join(t.TempDir(), "xkms-kubernetes-signer.yaml")
	if err := os.WriteFile(config, []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return config, sock
}

// syncBuffer is a log buffer run may write while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// startSigner runs the binary's run for tenant and key, with extra lines in
// its configuration, and returns an ExternalJWTSigner client on its socket,
// the socket path and the run's log. run creates the socket before it logs its
// start line, so startSigner returns only once both are there: a caller may
// read the start line from the log at once.
func startSigner(t *testing.T, x *xkmsd, tenant, key string, extra ...string) (externaljwtv1.ExternalJWTSignerClient, string, *syncBuffer) {
	t.Helper()
	config, sock := writeConfig(t, x, tenant, key, extra...)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	logs := &syncBuffer{}
	go func() { done <- run(ctx, []string{"-config", config}, logs) }()
	// returned is set once the start loop below has drained done, so the
	// cleanup neither waits on it again nor reports the failure twice.
	returned := false
	t.Cleanup(func() {
		cancel()
		if returned {
			return
		}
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
		var missing []string
		if _, err := os.Stat(sock); err != nil {
			missing = append(missing, "the signer socket")
		}
		// The handler writes a record in one Write, so the message in the
		// log means the whole line is.
		if !strings.Contains(logs.String(), "serving the ExternalJWTSigner socket") {
			missing = append(missing, "the start line in the log")
		}
		if len(missing) == 0 {
			break
		}
		select {
		case err := <-done:
			returned = true
			t.Fatalf("run returned before serving: %v\n%s", err, logs.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the signer did not start in time, missing: %s\n%s", strings.Join(missing, " and "), logs.String())
		}
		time.Sleep(10 * time.Millisecond)
	}

	conn, err := grpc.NewClient("unix://"+sock, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatalf("dial the signer: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return externaljwtv1.NewExternalJWTSignerClient(conn), sock, logs
}

func rpcContext(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

// claims is a service-account token's payload, base64url-encoded as the API
// server sends it.
func claims(t *testing.T) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{
		"iss": "https://kubernetes.default.svc.cluster.local",
		"sub": "system:serviceaccount:default:builder",
		"aud": []string{"https://kubernetes.default.svc.cluster.local"},
		"iat": 1765929600,
		"exp": 1765933200,
	})
	if err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw)
}

// signToken has the signer sign payload and returns the compact token.
func signToken(t *testing.T, signer externaljwtv1.ExternalJWTSignerClient, payload string) string {
	t.Helper()
	resp, err := signer.Sign(rpcContext(t), &externaljwtv1.SignJWTRequest{Claims: payload})
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return resp.GetHeader() + "." + payload + "." + resp.GetSignature()
}

// verify checks token with go-jose against the key the signer publishes
// under the token's kid and returns the kid.
func verify(t *testing.T, signer externaljwtv1.ExternalJWTSignerClient, token, payload string) string {
	t.Helper()
	jws, err := jose.ParseSignedCompact(token, apiServerAlgorithms)
	if err != nil {
		t.Fatalf("go-jose cannot parse the token: %v", err)
	}
	kid := jws.Signatures[0].Header.KeyID
	keys, err := signer.FetchKeys(rpcContext(t), &externaljwtv1.FetchKeysRequest{})
	if err != nil {
		t.Fatalf("FetchKeys: %v", err)
	}
	for _, k := range keys.GetKeys() {
		if k.GetKeyId() != kid {
			continue
		}
		pub, err := x509.ParsePKIXPublicKey(k.GetKey())
		if err != nil {
			t.Fatalf("fetched key %s is not PKIX: %v", kid, err)
		}
		got, err := jws.Verify(pub)
		if err != nil {
			t.Fatalf("go-jose refuses the token signed by %s: %v", kid, err)
		}
		want, _ := base64.RawURLEncoding.DecodeString(payload)
		if !bytes.Equal(got, want) {
			t.Fatalf("verified payload %q, want %q", got, want)
		}
		return kid
	}
	t.Fatalf("FetchKeys publishes no key %q", kid)
	return ""
}

func TestRun_AgainstXkmsd(t *testing.T) {
	x := startXkmsd(t)
	admin := x.client(t, tenantA)
	newKey(t, admin, "sa-signer")

	signer, _, logs := startSigner(t, x, tenantA, "sa-signer")
	ctx := rpcContext(t)

	md, err := signer.Metadata(ctx, &externaljwtv1.MetadataRequest{})
	if err != nil {
		t.Fatalf("Metadata: %v", err)
	}
	if got := md.GetMaxTokenExpirationSeconds(); got != int64((24 * time.Hour).Seconds()) {
		t.Fatalf("max_token_expiration_seconds %d, want the configured 24h", got)
	}
	// With neither policy key set, the start line says so.
	for _, k := range policyKeys {
		if want := k + "=unset"; !strings.Contains(logs.String(), want) {
			t.Errorf("start log lacks %q:\n%s", want, logs.String())
		}
	}

	payload := claims(t)
	old := signToken(t, signer, payload)
	if kid := verify(t, signer, old, payload); kid != "sa-signer/1" {
		t.Fatalf("kid %q, want sa-signer/1", kid)
	}

	// A rotation in go-xkms signs under the new version, and the old
	// token still verifies against the published keys.
	if _, err := admin.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "sa-signer"}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	fresh := signToken(t, signer, payload)
	if kid := verify(t, signer, fresh, payload); kid != "sa-signer/2" {
		t.Fatalf("kid after rotation %q, want sa-signer/2", kid)
	}
	if kid := verify(t, signer, old, payload); kid != "sa-signer/1" {
		t.Fatalf("kid of the token signed before the rotation %q, want sa-signer/1", kid)
	}
}

func TestRun_OtherTenantsKeyNotFound(t *testing.T) {
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "sa-signer")
	newKey(t, x.client(t, tenantB), "b-signer")

	// Tenant B's signer names tenant A's key: go-xkms answers as if the key
	// did not exist, and the signer stops before its socket exists.
	config, sock := writeConfig(t, x, tenantB, "sa-signer")
	var logs bytes.Buffer
	err := run(rpcContext(t), []string{"-config", config}, &logs)
	if err == nil {
		t.Fatal("tenant B's signer started on tenant A's key")
	}
	if !isNotFound(err.Error()) {
		t.Fatalf("run on tenant A's key: %v, want key not found", err)
	}
	if _, statErr := os.Lstat(sock); statErr == nil {
		t.Fatal("the signer created its socket for a key it cannot reach")
	}

	// The same certificate reaches tenant B's own key, so the refusal above
	// is the tenant boundary, not a failed login.
	own, _, _ := startSigner(t, x, tenantB, "b-signer")
	payload := claims(t)
	if kid := verify(t, own, signToken(t, own, payload), payload); kid != "b-signer/1" {
		t.Fatalf("kid %q, want b-signer/1", kid)
	}
}

func TestRun_NoKeyFileWritten(t *testing.T) {
	x := startXkmsd(t)
	admin := x.client(t, tenantA)
	newKey(t, admin, "sa-signer")

	work := t.TempDir()
	t.Chdir(work)

	signer, sock, _ := startSigner(t, x, tenantA, "sa-signer")
	payload := claims(t)
	verify(t, signer, signToken(t, signer, payload), payload)
	if _, err := admin.RotateKey(context.Background(), &transport.RotateKeyRequest{Backend: "software", KeyID: "sa-signer"}); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	verify(t, signer, signToken(t, signer, payload), payload)

	// Nothing under the working directory, and nothing beside the socket
	// but the socket itself.
	for _, dir := range []string{work, filepath.Dir(sock)} {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if path == dir || path == sock {
				return nil
			}
			if d.Type().IsRegular() {
				b, readErr := os.ReadFile(path)
				if readErr == nil && bytes.Contains(b, []byte("PRIVATE KEY")) {
					t.Errorf("the signer wrote a private key to %s", path)
				}
			}
			t.Errorf("the signer wrote %s", path)
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
}

// writePolicy writes body to a policy file and returns its path.
func writePolicy(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "policy.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun_PolicyDeniesAlgorithm(t *testing.T) {
	// The key is ECDSA P-256, which signs ES256 (ECDSA-SHA256); the policy
	// allows service-account tokens only under ECDSA-SHA384.
	const deny = `{"uses":[{"use":"service-account-token","allowed":["ECDSA-SHA384"]}]}`
	for _, key := range policyKeys {
		t.Run(key, func(t *testing.T) {
			x := startXkmsd(t)
			newKey(t, x.client(t, tenantA), "sa-signer")
			policy := writePolicy(t, deny)

			signer, _, logs := startSigner(t, x, tenantA, "sa-signer", fmt.Sprintf("%s: %q", key, policy))
			if want := key + "=" + policy; !strings.Contains(logs.String(), want) {
				t.Errorf("start log lacks %q:\n%s", want, logs.String())
			}
			resp, err := signer.Sign(rpcContext(t), &externaljwtv1.SignJWTRequest{Claims: claims(t)})
			if err == nil {
				t.Fatalf("Sign under a policy that refuses the key's algorithm returned %+v", resp)
			}
			if st := status.Convert(err); st.Code() != codes.FailedPrecondition ||
				!strings.Contains(st.Message(), tokensigner.ErrAlgorithmNotAllowed.Error()) {
				t.Fatalf("Sign: %v, want FailedPrecondition with %q", err, tokensigner.ErrAlgorithmNotAllowed)
			}
			if resp.GetSignature() != "" {
				t.Fatalf("a refused Sign returned the signature %q", resp.GetSignature())
			}
		})
	}
}

func TestRun_PolicyAllowsAlgorithm(t *testing.T) {
	const allow = `{"uses":[{"use":"service-account-token","allowed":["ECDSA-SHA256"]}]}`
	for _, key := range policyKeys {
		t.Run(key, func(t *testing.T) {
			x := startXkmsd(t)
			newKey(t, x.client(t, tenantA), "sa-signer")
			signer, _, _ := startSigner(t, x, tenantA, "sa-signer", fmt.Sprintf("%s: %q", key, writePolicy(t, allow)))
			payload := claims(t)
			if kid := verify(t, signer, signToken(t, signer, payload), payload); kid != "sa-signer/1" {
				t.Fatalf("kid %q, want sa-signer/1", kid)
			}
		})
	}
}

// TestRun_MatchingPoliciesRetireAlgorithm: an operator and a tenant policy
// that both retire ECDSA-SHA384 with the same deadline do not stop the
// signer: it serves its socket and signs under ECDSA-SHA256, before the
// deadline and after it.
func TestRun_MatchingPoliciesRetireAlgorithm(t *testing.T) {
	for name, until := range map[string]time.Time{
		"deadline ahead": time.Now().Add(time.Hour),
		"deadline past":  time.Now().Add(-time.Hour),
	} {
		t.Run(name, func(t *testing.T) {
			x := startXkmsd(t)
			newKey(t, x.client(t, tenantA), "sa-signer")
			policy := fmt.Sprintf(`{"uses":[{"use":"service-account-token","allowed":["ECDSA-SHA256","ECDSA-SHA384"],`+
				`"retired":[{"name":"ECDSA-SHA384","verify_until":%q}]}]}`, until.UTC().Format(time.RFC3339))
			signer, _, _ := startSigner(t, x, tenantA, "sa-signer",
				fmt.Sprintf("operator_policy: %q", writePolicy(t, policy)),
				fmt.Sprintf("tenant_policy: %q", writePolicy(t, policy)))
			payload := claims(t)
			if kid := verify(t, signer, signToken(t, signer, payload), payload); kid != "sa-signer/1" {
				t.Fatalf("kid %q, want sa-signer/1", kid)
			}
		})
	}
}

// TestRun_ConfigRefused starts no go-xkms: each of these stops the signer
// before it connects.
func TestRun_ConfigRefused(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "signer.sock")
	lines := []struct{ key, text string }{
		{"server", `server: "localhost:1"`},
		{"tls.cert", `tls: {key: k.pem, ca: ca.pem}`},
		{"tls.key", `tls: {cert: c.pem, ca: ca.pem}`},
		{"tls.ca", `tls: {cert: c.pem, key: k.pem}`},
		{"key", `key: sa-signer`},
		{"max_token_lifetime", `max_token_lifetime: 24h`},
		{"socket", fmt.Sprintf("socket: %q", sock)},
	}
	const tlsLine = `tls: {cert: c.pem, key: k.pem, ca: ca.pem}`
	// file is a complete configuration without the required key omit.
	file := func(omit string) string {
		var b strings.Builder
		tls := tlsLine
		for _, l := range lines {
			switch {
			case strings.HasPrefix(l.key, "tls."):
				if l.key == omit {
					tls = l.text
				}
			case l.key != omit:
				b.WriteString(l.text + "\n")
			}
		}
		return b.String() + tls + "\n"
	}

	type refusal struct{ name, body, want string }
	cases := []refusal{
		{"unknown key", file("") + "operater_policy: p.json\n", "operater_policy"},
		{"policy in a second document", file("") + "---\noperator_policy: p.json\n", "more than one YAML document"},
		{"empty second document", file("") + "---\n", "more than one YAML document"},
		{"document after an end marker", file("") + "...\n---\noperator_policy: p.json\n", "more than one YAML document"},
		{"malformed second document", file("") + "---\noperator_policy: [p.json\n", "after the first YAML document"},
		{"max_token_lifetime not a duration", file("max_token_lifetime") + "max_token_lifetime: soon\n", `max_token_lifetime "soon"`},
	}
	for _, l := range lines {
		cases = append(cases, refusal{"missing " + l.key, file(l.key), ": " + l.key + " is required"})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			config := filepath.Join(t.TempDir(), "signer.yaml")
			if err := os.WriteFile(config, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			refused(t, []string{"-config", config}, tc.want, sock)
		})
	}
	t.Run("no -config", func(t *testing.T) { refused(t, nil, "-config is required", sock) })
}

// TestLoadConfig_OneDocument accepts one document however it is marked: a
// start marker, an end marker and a comment after it are not a second one.
func TestLoadConfig_OneDocument(t *testing.T) {
	const body = "server: \"localhost:1\"\n" +
		"tls: {cert: c.pem, key: k.pem, ca: ca.pem}\n" +
		"key: sa-signer\n" +
		"max_token_lifetime: 24h\n" +
		"socket: signer.sock\n"
	for _, tc := range []struct{ name, body string }{
		{"plain", body},
		{"start marker", "---\n" + body},
		{"end marker and a comment after it", body + "...\n# the end\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := filepath.Join(t.TempDir(), "signer.yaml")
			if err := os.WriteFile(config, []byte(tc.body), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := loadConfig(config)
			if err != nil {
				t.Fatalf("loadConfig: %v", err)
			}
			if cfg.Key != "sa-signer" || cfg.Socket != "signer.sock" {
				t.Fatalf("loadConfig read key %q and socket %q", cfg.Key, cfg.Socket)
			}
		})
	}
}

// refused checks that run with args fails with an error holding want and
// leaves no socket at sock.
func refused(t *testing.T, args []string, want, sock string) {
	t.Helper()
	err := run(rpcContext(t), args, io.Discard)
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("run: %v, want an error with %q", err, want)
	}
	if _, statErr := os.Lstat(sock); statErr == nil {
		t.Fatal("the signer created its socket")
	}
}

func TestRun_PolicyFileRefused(t *testing.T) {
	cases := []struct {
		name, body string
		missing    bool
	}{
		{name: "missing file", missing: true},
		{name: "null", body: "null\n"},
		{name: "empty file", body: ""},
		{name: "unknown field", body: `{"uses":[],"extra":true}`},
		{name: "trailing data", body: `{"uses":[]} {}`},
		{name: "invalid policy", body: `{"uses":[{"use":"service-account-token","min_strength":-1}]}`},
	}
	x := startXkmsd(t)
	newKey(t, x.client(t, tenantA), "sa-signer")
	for _, key := range policyKeys {
		for _, tc := range cases {
			t.Run(key+"/"+tc.name, func(t *testing.T) {
				policy := filepath.Join(t.TempDir(), "absent.json")
				if !tc.missing {
					policy = writePolicy(t, tc.body)
				}
				config, sock := writeConfig(t, x, tenantA, "sa-signer", fmt.Sprintf("%s: %q", key, policy))
				var logs bytes.Buffer
				err := run(rpcContext(t), []string{"-config", config}, &logs)
				if err == nil {
					t.Fatal("the signer started with a policy file it should refuse")
				}
				if !strings.Contains(err.Error(), key) || !strings.Contains(err.Error(), policy) {
					t.Fatalf("error %q does not name the key %s and the path %s", err, key, policy)
				}
				if _, statErr := os.Lstat(sock); statErr == nil {
					t.Fatal("the signer created its socket with a refused policy file")
				}
			})
		}
		// The key is present but names no file.
		for name, value := range map[string]string{"no value": "", "null value": " null", "tilde value": " ~", "empty value": ` ""`} {
			t.Run(key+"/"+name, func(t *testing.T) {
				config, sock := writeConfig(t, x, tenantA, "sa-signer", key+":"+value)
				refused(t, []string{"-config", config}, config+": "+key+" is present but names no file", sock)
			})
		}
	}

	// Each file is a valid policy, but the tenant's allows an algorithm the
	// operator's does not. Nothing listens at this server's address, so an
	// error about the policies means the signer refused before connecting.
	t.Run("tenant_policy/outside operator_policy", func(t *testing.T) {
		operator := writePolicy(t, `{"uses":[{"use":"service-account-token","allowed":["ECDSA-SHA256"]}]}`)
		tenant := writePolicy(t, `{"uses":[{"use":"service-account-token","allowed":["ECDSA-SHA256","ECDSA-SHA384"]}]}`)
		unreachable := &xkmsd{addr: "localhost:1", dir: x.dir, ca: x.ca}
		config, sock := writeConfig(t, unreachable, tenantA, "sa-signer",
			fmt.Sprintf("operator_policy: %q", operator), fmt.Sprintf("tenant_policy: %q", tenant))
		err := run(rpcContext(t), []string{"-config", config}, io.Discard)
		if !errors.Is(err, policystore.ErrWiderThanOperator) {
			t.Fatalf("run: %v, want %v", err, policystore.ErrWiderThanOperator)
		}
		for _, want := range []string{"tenant_policy " + tenant, "operator_policy " + operator} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("error %q does not name %s", err, want)
			}
		}
		if _, statErr := os.Lstat(sock); statErr == nil {
			t.Fatal("the signer created its socket with a tenant policy outside the operator's")
		}
	})
}

// isNotFound reports whether msg says the key was not found.
func isNotFound(msg string) bool {
	m := strings.ToLower(msg)
	return strings.Contains(m, "not found") || strings.Contains(m, "notfound")
}
