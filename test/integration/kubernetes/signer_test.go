//go:build integration && kubernetes

package kubernetes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	externaljwtv1 "k8s.io/externaljwt/apis/v1"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/test/integration/xkmsdtest"
)

const (
	// tokenIssuer is the issuer the harness gives the API server
	// (apiServerFlags).
	tokenIssuer = "https://kubernetes.default.svc.cluster.local"

	// tokenAudience is the audience of the projected tokens: a service
	// outside the cluster that verifies them with OIDC.
	tokenAudience = "https://verifier.example.com"

	// tokenAccount and tokenPod are the service account the tokens name and
	// the Pod they are projected into, both in the namespace default.
	tokenAccount = "builder"
	tokenPod     = "builder"

	// tokenLifetime is the lifetime each token is requested with.
	tokenLifetime = time.Hour

	// keySetChangeWait bounds how long the API server takes to see a change
	// of the signer's key set: it fetches the set once per refresh hint, one
	// minute.
	keySetChangeWait = 3 * time.Minute

	// softHSMLibrary is where the devcontainer and Debian install SoftHSM.
	softHSMLibrary = "/usr/lib/softhsm/libsofthsm2.so"

	// softHSMRateWindow is how long each signing-rate measurement runs.
	softHSMRateWindow = 5 * time.Second
)

// apiServerTokenAlgorithms are the algorithms the external signer interface
// lets a token carry.
var apiServerTokenAlgorithms = []jose.SignatureAlgorithm{jose.RS256, jose.ES256, jose.ES384, jose.ES512}

// TestTokenSigner_APIServerAcceptance runs the xkms-kubernetes-signer binary
// as the only service-account token signer of a stock API server of each
// supported minor, against xkmsd over mutual TLS: an OIDC verifier accepts a
// projected token against the keys the API server publishes, still accepts it
// after a rotation together with a token of the new version, and refuses it
// once the old version is disabled. One run signs with a key in SoftHSM.
func TestTokenSigner_APIServerAcceptance(t *testing.T) {
	bin := buildPlugin(t, "xkms-kubernetes-signer")
	x := startAcceptanceXkmsd(t)
	software := &signerXkmsd{
		addr:    x.addr,
		cert:    x.certFile(),
		key:     x.keyFile(),
		ca:      filepath.Join(x.dir, "ca.pem"),
		backend: "software",
		client:  x.client(t),
	}
	softHSM := startSoftHSMXkmsd(t)

	for _, m := range SupportedMinors {
		t.Run(m.Name, func(t *testing.T) {
			t.Parallel()
			acceptTokens(t, bin, software, m)
		})
	}
	t.Run("SoftHSM", func(t *testing.T) {
		t.Parallel()
		acceptTokens(t, bin, softHSM, SupportedMinors[len(SupportedMinors)-1])
	})
}

// acceptTokens is the acceptance of one API server of minor m whose tokens a
// new key of x signs.
func acceptTokens(t *testing.T, bin string, x *signerXkmsd, m Minor) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	key := "sa-signer-" + strings.ReplaceAll(m.Name, ".", "-")
	x.newKey(ctx, t, key)
	socket := filepath.Join(socketDir(ctx, t), "signer.sock")
	x.startSigner(t, bin, socket, key)

	h, err := Start(ctx, t, Config{Minor: m, TokenSignerSocket: socket})
	if err != nil {
		t.Fatalf("start API server %s: %v", m.Name, err)
	}
	h.mustBeReady(ctx, t)
	h.createTokenPod(ctx, t)

	first := h.mustProjectToken(ctx, t)
	if got, want := tokenKeyID(t, first), key+"/1"; got != want {
		t.Fatalf("the first token names key %q, want %q", got, want)
	}
	h.mustAcceptToken(ctx, t, "the first token", first)

	// A rotation: the verifier accepts the token signed before it, and one
	// signed after it.
	if _, err := x.client.RotateKey(ctx, &transport.RotateKeyRequest{Backend: x.backend, KeyID: key}); err != nil {
		t.Fatalf("rotate %s: %v", key, err)
	}
	second := h.projectTokenUntilKeyID(ctx, t, key+"/2")
	h.mustAcceptToken(ctx, t, "the token signed before the rotation", first)
	h.mustAcceptToken(ctx, t, "the token signed after the rotation", second)

	// The old version disabled: its token is refused, by the verifier and by
	// the API server, and the current version's is still accepted.
	if _, err := x.client.DisableKeyVersion(ctx, &transport.KeyVersionRequest{Backend: x.backend, KeyID: key, Version: 1}); err != nil {
		t.Fatalf("disable %s version 1: %v", key, err)
	}
	h.mustRefuseToken(ctx, t, first)
	h.mustAcceptToken(ctx, t, "the current version's token after the old one was disabled", second)
	h.mustAcceptToken(ctx, t, "a new token after the old version was disabled", h.mustProjectToken(ctx, t))
}

// TestTokenSigner_SoftHSMRate signs through the xkms-kubernetes-signer
// binary with a key in SoftHSM and logs how many tokens it signs per second,
// one at a time and eight at once: the figures of the user guide's
// "Signing rate". It needs no API server.
func TestTokenSigner_SoftHSMRate(t *testing.T) {
	bin := buildPlugin(t, "xkms-kubernetes-signer")
	x := startSoftHSMXkmsd(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	const key = "sa-signer-rate"
	x.newKey(ctx, t, key)
	socket := filepath.Join(t.TempDir(), "signer.sock")
	x.startSigner(t, bin, socket, key)

	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	signer := externaljwtv1.NewExternalJWTSignerClient(conn)
	for _, callers := range []int{1, 8} {
		n, took := signTokens(ctx, t, signer, callers)
		t.Logf("SoftHSM, ES256, %d at once: %.0f tokens per second", callers, float64(n)/took.Seconds())
	}
}

// signTokens signs tokens with callers goroutines for softHSMRateWindow and
// returns how many were signed and the time it took.
func signTokens(ctx context.Context, t *testing.T, signer externaljwtv1.ExternalJWTSignerClient, callers int) (int64, time.Duration) {
	t.Helper()
	claims, err := json.Marshal(map[string]any{
		"iss": tokenIssuer,
		"sub": "system:serviceaccount:default:" + tokenAccount,
		"aud": []string{tokenAudience},
	})
	if err != nil {
		t.Fatal(err)
	}
	req := &externaljwtv1.SignJWTRequest{Claims: base64.RawURLEncoding.EncodeToString(claims)}
	var signed atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for time.Since(start) < softHSMRateWindow {
				if _, err := signer.Sign(ctx, req); err != nil {
					t.Errorf("Sign: %v", err)
					return
				}
				signed.Add(1)
			}
		}()
	}
	wg.Wait()
	took := time.Since(start)
	if t.Failed() {
		t.FailNow()
	}
	return signed.Load(), took
}

// signerXkmsd is an xkmsd the signer binary reaches over gRPC with mutual
// TLS: its address, the client credential, and the backend that holds the
// signing keys.
type signerXkmsd struct {
	addr, cert, key, ca string
	backend             string
	client              sdk.Client
}

// newKey creates an ECDSA P-256 signing key, the signer's default algorithm.
func (x *signerXkmsd) newKey(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	if _, err := x.client.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend:   x.backend,
		KeyID:     name,
		KeyType:   "ECDSA",
		Algorithm: "ECDSA",
		Curve:     "P-256",
	}); err != nil {
		t.Fatalf("generate %s in backend %s: %v", name, x.backend, err)
	}
}

// startSigner runs the signer binary for key and waits until its socket
// answers Metadata.
func (x *signerXkmsd) startSigner(t *testing.T, bin, socket, key string) *pluginProcess {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "server: %q\n", x.addr)
	fmt.Fprintf(&b, "tls:\n  cert: %q\n  key: %q\n  ca: %q\n", x.cert, x.key, x.ca)
	fmt.Fprintf(&b, "backend: %q\nkey: %q\nmax_token_lifetime: 24h\nsocket: %q\n", x.backend, key, socket)
	return runPlugin(t, bin, b.String(), socket, func(ctx context.Context) bool {
		conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return false
		}
		defer func() { _ = conn.Close() }()
		_, err = externaljwtv1.NewExternalJWTSignerClient(conn).Metadata(ctx, &externaljwtv1.MetadataRequest{})
		return err == nil
	})
}

// pkcs11Xkmsd is the xkmsd binary built with the PKCS#11 backend. The tests
// that need it share one build; TestMain removes it.
var pkcs11Xkmsd struct {
	once sync.Once
	dir  string
	err  error
}

// TestMain removes the shared xkmsd build after the last test.
func TestMain(m *testing.M) {
	code := m.Run()
	if dir := pkcs11Xkmsd.dir; dir != "" {
		if err := os.RemoveAll(dir); err != nil {
			fmt.Fprintf(os.Stderr, "remove the shared xkmsd build: %v\n", err)
			code = max(code, 1)
		}
	}
	os.Exit(code)
}

// buildPKCS11Xkmsd returns the path of the xkmsd binary with the PKCS#11
// backend, which the first caller builds. A failed build fails every caller.
func buildPKCS11Xkmsd(t *testing.T) string {
	t.Helper()
	root := moduleRoot(t)
	b := &pkcs11Xkmsd
	b.once.Do(func() {
		if b.dir, b.err = os.MkdirTemp("", "xkmsd-pkcs11-"); b.err != nil {
			return
		}
		b.err = xkmsdtest.Build(root, "codec_cbor codec_json codec_msgpack pkcs11", filepath.Join(b.dir, "xkmsd"), "./cmd/xkmsd")
	})
	if b.err != nil {
		t.Fatal(b.err)
	}
	return filepath.Join(b.dir, "xkmsd")
}

// startSoftHSMXkmsd runs the xkmsd binary, built with the PKCS#11 backend,
// over a new SoftHSM token, and returns it with the credential `xkmsd init`
// issued. It is a process of its own because PKCS#11 needs a build tag this
// package is not built with.
func startSoftHSMXkmsd(t *testing.T) *signerXkmsd {
	t.Helper()
	const (
		label = "xkms-token-signer"
		pin   = "signer-user-pin"
		// pinCredential names pin in xkmsd's credential store.
		pinCredential = "token-signer-pin"
		soPIN         = "signer-so-pin"
		passphrase    = "token-signer-barrier-passphrase"
	)
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	tokens := filepath.Join(dir, "tokens")
	for _, d := range []string{data, tokens} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	conf := filepath.Join(dir, "softhsm2.conf")
	if err := os.WriteFile(conf, []byte("directories.tokendir = "+tokens+"\nobjectstore.backend = file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	library := softHSMLibrary
	if env := os.Getenv("SOFTHSM2_LIB"); env != "" {
		library = env
	}
	env := append(os.Environ(), "SOFTHSM2_CONF="+conf, "XKMS_SO_PIN="+passphrase)
	run := func(name string, args ...string) {
		t.Helper()
		cmd := exec.Command(name, args...)
		cmd.Dir = dir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%s %s: %v\n%s", filepath.Base(name), args[0], err, out)
		}
	}
	run("softhsm2-util", "--init-token", "--free", "--label", label, "--so-pin", soPIN, "--pin", pin)

	ports, err := freePorts(2)
	if err != nil {
		t.Fatal(err)
	}
	// Released after xkmsd has stopped: its cleanup is registered below.
	t.Cleanup(func() { releasePorts(ports) })
	// xkmsd takes the token's PIN only as a reference to a stored credential,
	// and resolves it at start: a first boot without the PKCS#11 backend stores it.
	base := fmt.Sprintf(softHSMXkmsdConfig, ports[0], ports[1], data)
	seed := filepath.Join(dir, "seed.yaml")
	config := filepath.Join(dir, "xkmsd.yaml")
	for path, backend := range map[string]string{
		seed:   "  pkcs11:\n    enabled: false\n",
		config: fmt.Sprintf("  pkcs11:\n    enabled: true\n    library: %q\n    token: %q\n    pin: \"credential://%s\"\n", library, label, pinCredential),
	} {
		if err := os.WriteFile(path, []byte(base+backend), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	bin := buildPKCS11Xkmsd(t)
	run(bin, "init", "--config", seed, "--data-dir", data, "--hostname", "localhost", "--admin-factor", "mtls")

	url := fmt.Sprintf("https://localhost:%d", ports[0])
	// boot runs xkmsd with the settings at path and unseals it. The context it
	// returns ends when xkmsd exits, so the steps that use it then fail at once.
	boot := func(path string) (context.Context, *http.Client, *pluginProcess) {
		t.Helper()
		logs := path + ".log"
		logFile, err := os.Create(logs)
		if err != nil {
			t.Fatal(err)
		}
		p := &pluginProcess{logs: logs, done: make(chan error, 1)}
		p.cmd = exec.Command(bin, "-config", path)
		p.cmd.Dir = dir
		p.cmd.Env = env
		p.cmd.Stdout = logFile
		p.cmd.Stderr = logFile
		waited, err := startTied(p.cmd)
		if err != nil {
			_ = logFile.Close()
			t.Fatalf("start xkmsd: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		t.Cleanup(cancel)
		go func() {
			err := <-waited
			_ = logFile.Close()
			cancel()
			p.done <- err
		}()
		t.Cleanup(func() { p.stop(t) })
		var admin *http.Client
		sealed, err := xkmsdtest.SealedWindowClient(ctx, filepath.Join(data, "unified-tls", "cert.pem"))
		if err == nil {
			err = xkmsdtest.OpenBarrier(ctx, sealed, url, []byte(passphrase))
		}
		if err == nil {
			admin, err = xkmsdtest.AdminClient(ctx, url, data)
		}
		if err != nil {
			t.Fatalf("unseal xkmsd: %v\n%s", err, p.log())
		}
		return ctx, admin, p
	}
	ctx, admin, p := boot(seed)
	if err := storeCredential(ctx, admin, url, pinCredential, pin); err != nil {
		t.Fatalf("store the token's PIN: %v\n%s", err, p.log())
	}
	p.stop(t)
	ctx, _, p = boot(config)

	x := &signerXkmsd{
		addr:    fmt.Sprintf("localhost:%d", ports[1]),
		cert:    filepath.Join(data, "admin-cert.pem"),
		key:     filepath.Join(data, "admin-key.pem"),
		ca:      filepath.Join(data, "unified-tls", "ca-bundle.pem"),
		backend: "pkcs11",
	}
	c, err := sdk.New(&sdk.BackendConfig{
		Protocol:    sdk.ProtocolGRPC,
		Address:     x.addr,
		TLSCertFile: x.cert,
		TLSKeyFile:  x.key,
		TLSCAFile:   x.ca,
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	for {
		err := c.Connect(ctx)
		if err == nil {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("connect to xkmsd: %v\n%s", err, p.log())
		case <-time.After(250 * time.Millisecond):
		}
	}
	x.client = c
	return x
}

// storeCredential stores value under name in the credential store of the xkmsd
// at url. The routes finish composing after xkmsd answers /health, so 401 and
// 503 are retried until ctx ends.
func storeCredential(ctx context.Context, admin *http.Client, url, name, value string) error {
	body, err := json.Marshal(map[string]any{"name": name, "value": []byte(value)})
	if err != nil {
		return err
	}
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url+"/api/v1/credentials/submit", bytes.NewReader(body))
		if err != nil {
			return err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := admin.Do(req)
		if err != nil {
			return err
		}
		_ = resp.Body.Close()
		switch {
		case resp.StatusCode/100 == 2:
			return nil
		case resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusServiceUnavailable:
			return fmt.Errorf("POST /api/v1/credentials/submit: %s", resp.Status)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("POST /api/v1/credentials/submit: %s: %w", resp.Status, ctx.Err())
		case <-time.After(250 * time.Millisecond):
		}
	}
}

// softHSMXkmsdConfig is the configuration of startSoftHSMXkmsd's xkmsd: the
// REST and gRPC ports and the data directory. The PKCS#11 backend is appended.
const softHSMXkmsdConfig = `server:
  host: "localhost"
  rest_port: %[1]d
  grpc_port: %[2]d
protocols:
  unix: false
  rest: true
  grpc: true
  quic: false
  mcp: false
tls:
  enabled: true
  server_cn: localhost
  min_version: TLS1.3
  client_auth: verify
  client_cas:
    - %[3]s/ca-bundle.pem
auth:
  enabled: true
  type: composite
  piv_login:
    enabled: true
    allow_unattested: true
ca:
  enabled: true
  identity:
    - subject:
        cn: "Token signer test Root CA"
        organization: "XKMS Tests"
      valid: 10
      keys:
        - algorithm: "ECDSA"
          ecc-curve: "P-256"
          key_type: "CA"
      keystore-type: "software"
      is-root: true
  selected-ca: 0
  default-validity-days: 365
logging:
  level: info
  format: json
datastore:
  engine: file
  path: %[3]s
default_backend: software
credentials:
  seal_strategy: barrier
backend_pin:
  strategy: sealed
barrier:
  enabled: true
  strategy: passphrase
backends:
  software:
    enabled: true
    path: %[3]s/software
`

// postJSON creates the object v at path and decodes the answer into out,
// unless out is nil.
func (h *Harness) postJSON(ctx context.Context, path string, v, out any) error {
	body, err := json.Marshal(v)
	if err != nil {
		return err
	}
	code, resp, err := h.do(ctx, http.MethodPost, path, body)
	if err != nil {
		return err
	}
	if code != http.StatusCreated {
		return fmt.Errorf("POST %s: %d %s", path, code, strings.TrimSpace(string(resp)))
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp, out)
}

// createTokenPod creates the service account and a Pod that projects a token
// of it for tokenAudience. No node runs the Pod: the test requests the token
// the way a kubelet does.
func (h *Harness) createTokenPod(ctx context.Context, t *testing.T) {
	t.Helper()
	if err := h.postJSON(ctx, "/api/v1/namespaces/default/serviceaccounts", map[string]any{
		"apiVersion": "v1",
		"kind":       "ServiceAccount",
		"metadata":   map[string]any{"name": tokenAccount},
	}, nil); err != nil {
		t.Fatalf("create the service account: %v", err)
	}
	if err := h.postJSON(ctx, "/api/v1/namespaces/default/pods", map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": tokenPod},
		"spec": map[string]any{
			"serviceAccountName":           tokenAccount,
			"automountServiceAccountToken": false,
			"containers": []any{map[string]any{
				"name":  "app",
				"image": "registry.example.com/app",
				"volumeMounts": []any{map[string]any{
					"name": "token", "mountPath": "/var/run/secrets/tokens",
				}},
			}},
			"volumes": []any{map[string]any{
				"name": "token",
				"projected": map[string]any{"sources": []any{map[string]any{
					"serviceAccountToken": map[string]any{
						"path":              "token",
						"audience":          tokenAudience,
						"expirationSeconds": int64(tokenLifetime / time.Second),
					},
				}}},
			}},
		},
	}, nil); err != nil {
		t.Fatalf("create the Pod: %v", err)
	}
}

// projectToken requests the token of the Pod's projected volume with the
// TokenRequest a kubelet sends for it.
func (h *Harness) projectToken(ctx context.Context) (string, error) {
	var resp struct {
		Status struct {
			Token string `json:"token"`
		} `json:"status"`
	}
	if err := h.postJSON(ctx, "/api/v1/namespaces/default/serviceaccounts/"+tokenAccount+"/token", map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenRequest",
		"spec": map[string]any{
			"audiences":         []string{tokenAudience},
			"expirationSeconds": int64(tokenLifetime / time.Second),
			"boundObjectRef":    map[string]any{"apiVersion": "v1", "kind": "Pod", "name": tokenPod},
		},
	}, &resp); err != nil {
		return "", err
	}
	if resp.Status.Token == "" {
		return "", errors.New("the TokenRequest returned no token")
	}
	return resp.Status.Token, nil
}

func (h *Harness) mustProjectToken(ctx context.Context, t *testing.T) string {
	t.Helper()
	token, err := h.projectToken(ctx)
	if err != nil {
		t.Fatalf("request a projected token: %v\n%s", err, h.Logs(context.Background()))
	}
	return token
}

// projectTokenUntilKeyID requests tokens until one names keyID. Every
// request must succeed: a rotation never stops the API server from issuing.
func (h *Harness) projectTokenUntilKeyID(ctx context.Context, t *testing.T, keyID string) string {
	t.Helper()
	deadline := time.Now().Add(keySetChangeWait)
	for {
		token := h.mustProjectToken(ctx, t)
		got := tokenKeyID(t, token)
		if got == keyID {
			return token
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s the API server still issues tokens of key %q, want %q", keySetChangeWait, got, keyID)
		}
		time.Sleep(5 * time.Second)
	}
}

// tokenKeyID is the key identifier in the token's header.
func tokenKeyID(t *testing.T, token string) string {
	t.Helper()
	tok, err := jwt.ParseSigned(token, apiServerTokenAlgorithms)
	if err != nil {
		t.Fatalf("parse the token: %v", err)
	}
	return tok.Headers[0].KeyID
}

// getJSON decodes the answer to GET path into out.
func (h *Harness) getJSON(ctx context.Context, path string, out any) error {
	code, body, err := h.get(ctx, path)
	if err != nil {
		return err
	}
	if code != http.StatusOK {
		return fmt.Errorf("GET %s: %d %s", path, code, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

// errKeyNotPublished reports a token whose key the issuer does not publish.
var errKeyNotPublished = errors.New("the issuer publishes no key with the token's key identifier")

// verifyOIDC verifies token as a service outside the cluster does: from the
// issuer's discovery document and the key set it names, read anew, with
// go-jose, which shares no code with the signer. The key set is read from the
// harness's address, because the issuer's name does not resolve here.
func (h *Harness) verifyOIDC(ctx context.Context, token string) error {
	var discovery struct {
		Issuer     string                    `json:"issuer"`
		JWKSURI    string                    `json:"jwks_uri"`
		Algorithms []jose.SignatureAlgorithm `json:"id_token_signing_alg_values_supported"`
	}
	if err := h.getJSON(ctx, "/.well-known/openid-configuration", &discovery); err != nil {
		return err
	}
	if discovery.Issuer != tokenIssuer {
		return fmt.Errorf("the discovery document names issuer %q, want %q", discovery.Issuer, tokenIssuer)
	}
	if !strings.HasSuffix(discovery.JWKSURI, "/openid/v1/jwks") {
		return fmt.Errorf("the discovery document names key set %q", discovery.JWKSURI)
	}
	var keys jose.JSONWebKeySet
	if err := h.getJSON(ctx, "/openid/v1/jwks", &keys); err != nil {
		return err
	}
	return verifyToken(token, discovery.Algorithms, keys)
}

// verifyToken checks token's algorithm, signature, issuer, subject, audience
// and lifetime against the published algorithms and keys.
func verifyToken(token string, algorithms []jose.SignatureAlgorithm, keys jose.JSONWebKeySet) error {
	tok, err := jwt.ParseSigned(token, algorithms)
	if err != nil {
		return err
	}
	published := keys.Key(tok.Headers[0].KeyID)
	if len(published) == 0 {
		return fmt.Errorf("%w: %q", errKeyNotPublished, tok.Headers[0].KeyID)
	}
	if len(published) > 1 || !published[0].IsPublic() {
		return fmt.Errorf("key %q is published %d times or is no public key", tok.Headers[0].KeyID, len(published))
	}
	var claims jwt.Claims
	if err := tok.Claims(published[0].Key, &claims); err != nil {
		return err
	}
	if claims.Expiry == nil {
		return errors.New("the token does not expire")
	}
	return claims.ValidateWithLeeway(jwt.Expected{
		Issuer:      tokenIssuer,
		Subject:     "system:serviceaccount:default:" + tokenAccount,
		AnyAudience: jwt.Audience{tokenAudience},
		Time:        time.Now(),
	}, 10*time.Second)
}

// tokenAuthenticated asks the API server itself whether it accepts token.
func (h *Harness) tokenAuthenticated(ctx context.Context, token string) (bool, error) {
	var resp struct {
		Status struct {
			Authenticated bool     `json:"authenticated"`
			Audiences     []string `json:"audiences"`
		} `json:"status"`
	}
	if err := h.postJSON(ctx, "/apis/authentication.k8s.io/v1/tokenreviews", map[string]any{
		"apiVersion": "authentication.k8s.io/v1",
		"kind":       "TokenReview",
		"spec":       map[string]any{"token": token, "audiences": []string{tokenAudience}},
	}, &resp); err != nil {
		return false, err
	}
	return resp.Status.Authenticated && slices.Contains(resp.Status.Audiences, tokenAudience), nil
}

// mustAcceptToken requires that the OIDC verifier and the API server accept
// token now.
func (h *Harness) mustAcceptToken(ctx context.Context, t *testing.T, what, token string) {
	t.Helper()
	if err := h.verifyOIDC(ctx, token); err != nil {
		t.Fatalf("the OIDC verifier refuses %s: %v", what, err)
	}
	ok, err := h.tokenAuthenticated(ctx, token)
	if err != nil {
		t.Fatalf("TokenReview of %s: %v", what, err)
	}
	if !ok {
		t.Fatalf("the API server refuses %s", what)
	}
}

// mustRefuseToken requires that, within keySetChangeWait, the OIDC verifier
// refuses token because its key is no longer published, and that the API
// server refuses it too.
func (h *Harness) mustRefuseToken(ctx context.Context, t *testing.T, token string) {
	t.Helper()
	deadline := time.Now().Add(keySetChangeWait)
	for {
		verifyErr := h.verifyOIDC(ctx, token)
		if verifyErr != nil && !errors.Is(verifyErr, errKeyNotPublished) {
			t.Fatalf("the OIDC verifier refuses the disabled version's token for another reason: %v", verifyErr)
		}
		ok, err := h.tokenAuthenticated(ctx, token)
		if err != nil {
			t.Fatalf("TokenReview of the disabled version's token: %v", err)
		}
		if verifyErr != nil && !ok {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s a disabled version's token is still accepted (OIDC verifier: %v, API server: %v)",
				keySetChangeWait, verifyErr == nil, ok)
		}
		time.Sleep(5 * time.Second)
	}
}
