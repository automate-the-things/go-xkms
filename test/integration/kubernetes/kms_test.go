//go:build integration && kubernetes

package kubernetes

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/encoding/protowire"
	kmsapi "k8s.io/kms/apis/v2"

	apigrpc "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/kmsplugin"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	sdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// kmsTenant is the tenant the plugin's client certificate names.
const kmsTenant = "cluster-tenant"

// kmsPrefix starts every Secret the API server stores through the KMS v2
// provider the harness names xkms-1 (encryptionConfig).
const kmsPrefix = "k8s:enc:kms:v2:xkms-1:"

// keyIDChangeWait bounds how long the API server takes to see a new key_id:
// it asks the plugin's Status once a minute while healthy.
const keyIDChangeWait = 3 * time.Minute

// notReadyWindow is how long an API server whose only KMS plugin is down
// must stay not ready.
const notReadyWindow = 45 * time.Second

// kmsCheckFailed marks a failed KMS health check in a verbose /readyz body:
// "[-]kms-provider-0 failed" for one provider, "[-]kms-providers failed"
// when the encryption configuration reloads.
const kmsCheckFailed = "[-]kms-provider"

// TestKMSPlugin_APIServerAcceptance runs the xkms-kubernetes-kms binary as
// the only encryption provider of a stock API server of each supported minor,
// against xkmsd over mutual TLS: a Secret is sealed at rest, survives an API
// server restart, a key rotation and a move to a second key, and with the
// plugin stopped the API server does not become ready.
func TestKMSPlugin_APIServerAcceptance(t *testing.T) {
	bin := buildPlugin(t, "xkms-kubernetes-kms")
	x := startAcceptanceXkmsd(t)
	admin := x.client(t)

	for _, m := range SupportedMinors {
		t.Run(m.Name, func(t *testing.T) {
			t.Parallel()
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
			defer cancel()

			suffix := strings.ReplaceAll(m.Name, ".", "-")
			first, second := "cluster-kek-a-"+suffix, "cluster-kek-b-"+suffix
			x.newKey(t, admin, first)
			x.newKey(t, admin, second)

			socket := filepath.Join(socketDir(ctx, t), "kms.sock")
			plugin := x.startPlugin(t, bin, socket, first)

			h, err := Start(ctx, t, Config{Minor: m, KMSSockets: []string{socket}})
			if err != nil {
				t.Fatalf("start API server %s: %v", m.Name, err)
			}
			h.mustBeReady(ctx, t)

			// A Secret is stored sealed: no clear text in etcd, the KMS v2
			// prefix, and the key_id the plugin reports.
			clear := "acceptance-" + randomHex(t, 16)
			h.createSecret(ctx, t, "first", clear)
			firstKeyID := pluginKeyID(ctx, t, socket)
			if got := h.storedKeyID(ctx, t, "first", clear); got != firstKeyID {
				t.Fatalf("stored key_id %q, plugin Status key_id %q", got, firstKeyID)
			}

			// A restarted API server has no seed cached: it reads the
			// Secret through the plugin.
			h.restart(ctx, t)
			h.mustBeReady(ctx, t)
			h.mustReadSecret(ctx, t, "first", clear)

			// A rotation in go-xkms: the old Secret still reads and a new
			// Secret is sealed under the new key_id.
			if _, err := admin.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: first}); err != nil {
				t.Fatalf("rotate %s: %v", first, err)
			}
			rotatedKeyID := pluginKeyID(ctx, t, socket)
			if rotatedKeyID == firstKeyID {
				t.Fatalf("key_id %q did not change after the rotation", rotatedKeyID)
			}
			h.mustReadSecret(ctx, t, "first", clear)
			rotatedClear := "rotated-" + randomHex(t, 16)
			rotatedName := h.writeUntilKeyID(ctx, t, "rotated", rotatedClear, rotatedKeyID)

			// The API server now seals under the rotated key_id. Restarted, it
			// has no seed cached, so the first Secret, sealed under the previous
			// version of the same key, reads only if the plugin decrypts that
			// version, with its configuration unchanged.
			h.restart(ctx, t)
			h.mustBeReady(ctx, t)
			h.mustReadSecret(ctx, t, "first", clear)
			h.mustReadSecret(ctx, t, rotatedName, rotatedClear)

			// A move to a second key, the first still listed to decrypt.
			plugin.stop(t)
			plugin = x.startPlugin(t, bin, socket, second, first)
			secondKeyID := pluginKeyID(ctx, t, socket)
			if secondKeyID == rotatedKeyID {
				t.Fatalf("key_id %q did not change after the move to %s", secondKeyID, second)
			}
			movedClear := "moved-" + randomHex(t, 16)
			movedName := h.writeUntilKeyID(ctx, t, "moved", movedClear, secondKeyID)
			h.restart(ctx, t)
			h.mustBeReady(ctx, t)
			h.mustReadSecret(ctx, t, "first", clear)
			h.mustReadSecret(ctx, t, rotatedName, rotatedClear)
			h.mustReadSecret(ctx, t, movedName, movedClear)

			// With the plugin stopped, a restarted API server does not
			// become ready.
			plugin.stop(t)
			h.restart(ctx, t)
			h.mustFailKMSReadiness(ctx, t, m.Name)

			// The same plugin back: the API server becomes ready and reads
			// the first Secret, so the wait above was the plugin's absence.
			x.startPlugin(t, bin, socket, second, first)
			h.mustBeReady(ctx, t)
			h.mustReadSecret(ctx, t, "first", clear)
		})
	}
}

// buildPlugin builds the command cmd/<name> with the kubernetes tag.
func buildPlugin(t *testing.T, name string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-tags", "kubernetes", "-o", bin, "./cmd/"+name)
	cmd.Dir = moduleRoot(t)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", name, err, out)
	}
	return bin
}

// moduleRoot is the directory of this module's go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "env", "GOMOD").Output()
	if err != nil {
		t.Fatalf("go env GOMOD: %v", err)
	}
	return filepath.Dir(strings.TrimSpace(string(out)))
}

// socketDir is a directory the API server container sees at the same path:
// under the working directory inside the devcontainer, whose workspace
// volume the harness's containers mount; a temporary directory on a host,
// which the harness bind-mounts.
func socketDir(ctx context.Context, t *testing.T) string {
	t.Helper()
	peer, err := peerContainer(ctx)
	if err != nil || peer == "" {
		return t.TempDir()
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(wd, "kms-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// acceptanceXkmsd is an in-process xkmsd gRPC server that requires a client
// certificate and takes the caller's tenant from it.
type acceptanceXkmsd struct {
	addr string
	dir  string
	ca   *testutil.TestCA
}

func startAcceptanceXkmsd(t *testing.T) *acceptanceXkmsd {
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
	// The plugin's Status is healthy only when xkmsd reports the algorithms
	// the policies allow, and xkmsd reads those from its crypto policy store.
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
	x := &acceptanceXkmsd{addr: fmt.Sprintf("localhost:%d", srv.Port()), dir: dir, ca: ca}
	c, err := testutil.GenerateTestTenantClientCert(ca, "kms-plugin-"+kmsTenant, kmsTenant)
	if err != nil {
		t.Fatalf("client certificate: %v", err)
	}
	if err := os.WriteFile(x.certFile(), c.CertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(x.keyFile(), c.KeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return x
}

func (x *acceptanceXkmsd) certFile() string { return filepath.Join(x.dir, "plugin.pem") }
func (x *acceptanceXkmsd) keyFile() string  { return filepath.Join(x.dir, "plugin-key.pem") }

// client is an SDK client of the plugin's tenant.
func (x *acceptanceXkmsd) client(t *testing.T) sdk.Client {
	t.Helper()
	c, err := sdk.New(&sdk.BackendConfig{
		Protocol:    sdk.ProtocolGRPC,
		Address:     x.addr,
		TLSCertFile: x.certFile(),
		TLSKeyFile:  x.keyFile(),
		TLSCAFile:   filepath.Join(x.dir, "ca.pem"),
	})
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	if err := c.Connect(context.Background()); err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func (x *acceptanceXkmsd) newKey(t *testing.T, c sdk.Client, name string) {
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

// pluginProcess is one running plugin binary.
type pluginProcess struct {
	cmd     *exec.Cmd
	logs    string
	done    chan error
	stopped bool
}

// startPlugin runs the plugin binary with one configuration file and waits
// until its socket answers a healthy Status.
func (x *acceptanceXkmsd) startPlugin(t *testing.T, bin, socket, encryptKey string, decryptKeys ...string) *pluginProcess {
	t.Helper()
	var b strings.Builder
	fmt.Fprintf(&b, "server: %q\n", x.addr)
	fmt.Fprintf(&b, "tls:\n  cert: %q\n  key: %q\n  ca: %q\n", x.certFile(), x.keyFile(), filepath.Join(x.dir, "ca.pem"))
	fmt.Fprintf(&b, "encrypt_key: %q\n", encryptKey)
	if len(decryptKeys) > 0 {
		b.WriteString("decrypt_keys:\n")
		for _, k := range decryptKeys {
			fmt.Fprintf(&b, "  - %q\n", k)
		}
	}
	fmt.Fprintf(&b, "socket: %q\n", socket)
	return runPlugin(t, bin, b.String(), socket, func(ctx context.Context) bool {
		st, err := pluginStatus(ctx, socket)
		return err == nil && st.Healthz == kmsplugin.Healthy
	})
}

// runPlugin runs the plugin binary bin with one configuration file holding
// settings and waits until its socket exists and healthy reports true.
func runPlugin(t *testing.T, bin, settings, socket string, healthy func(context.Context) bool) *pluginProcess {
	t.Helper()
	dir := t.TempDir()
	config := filepath.Join(dir, "plugin.yaml")
	if err := os.WriteFile(config, []byte(settings), 0o600); err != nil {
		t.Fatal(err)
	}
	logs := filepath.Join(dir, "plugin.log")
	logFile, err := os.Create(logs)
	if err != nil {
		t.Fatal(err)
	}
	p := &pluginProcess{logs: logs, done: make(chan error, 1)}
	p.cmd = exec.Command(bin, "-config", config)
	p.cmd.Stdout = logFile
	p.cmd.Stderr = logFile
	// startTied, not Start: a go test -timeout panic skips the t.Cleanup
	// below, and the plugin must not outlive the test process.
	waited, err := startTied(p.cmd)
	if err != nil {
		_ = logFile.Close()
		t.Fatalf("start the plugin: %v", err)
	}
	go func() {
		err := <-waited
		_ = logFile.Close()
		p.done <- err
	}()
	t.Cleanup(func() { p.stop(t) })

	deadline := time.Now().Add(20 * time.Second)
	for {
		select {
		case err := <-p.done:
			p.stopped = true
			t.Fatalf("the plugin exited before serving: %v\n%s", err, p.log())
		default:
		}
		if _, err := os.Stat(socket); err == nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			ok := healthy(ctx)
			cancel()
			if ok {
				return p
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the plugin did not become healthy\n%s", p.log())
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func (p *pluginProcess) log() string {
	b, _ := os.ReadFile(p.logs)
	return string(b)
}

// stop ends the plugin with SIGTERM, the way a node stops it.
func (p *pluginProcess) stop(t *testing.T) {
	t.Helper()
	if p.stopped {
		return
	}
	p.stopped = true
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-p.done:
		if err != nil {
			t.Errorf("the plugin exited with %v\n%s", err, p.log())
		}
	case <-time.After(15 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
		t.Errorf("the plugin did not stop on SIGTERM\n%s", p.log())
	}
}

func pluginStatus(ctx context.Context, socket string) (*kmsapi.StatusResponse, error) {
	conn, err := grpc.NewClient("unix://"+socket, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	return kmsapi.NewKeyManagementServiceClient(conn).Status(ctx, &kmsapi.StatusRequest{})
}

// pluginKeyID is the key_id the plugin's Status reports now.
func pluginKeyID(ctx context.Context, t *testing.T, socket string) string {
	t.Helper()
	st, err := pluginStatus(ctx, socket)
	if err != nil {
		t.Fatalf("plugin Status: %v", err)
	}
	if st.Healthz != kmsplugin.Healthy || st.KeyId == "" {
		t.Fatalf("plugin Status healthz %q key_id %q", st.Healthz, st.KeyId)
	}
	return st.KeyId
}

func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func (h *Harness) mustBeReady(ctx context.Context, t *testing.T) {
	t.Helper()
	wait, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err := h.WaitReady(wait); err != nil {
		t.Fatalf("API server not ready: %v\n%s", err, h.Logs(context.Background()))
	}
}

// mustFailKMSReadiness requires that, for notReadyWindow, the API server is
// never ready and that its readiness fails because of the KMS provider: a
// verbose /readyz must name a failed KMS check, and a final probe after the
// window, bounded by finalProbeWindow, must answer and still name it. A slow
// start for another reason, with no answer or with only other checks
// failing, does not pass, nor does an old KMS failure followed by errors.
func (h *Harness) mustFailKMSReadiness(ctx context.Context, t *testing.T, minor string) {
	t.Helper()
	var o outageCheck
	deadline := time.Now().Add(notReadyWindow)
	for time.Now().Before(deadline) {
		o.observe(h.probeReadyz(ctx))
		if o.ready {
			t.Fatalf("API server %s became ready with its only KMS plugin stopped", minor)
		}
		time.Sleep(time.Second)
	}
	// The window's last answer may be an error: a final probe, bounded,
	// must still answer and name the failed KMS check.
	final := time.Now().Add(finalProbeWindow)
	for {
		p := h.probeReadyz(ctx)
		o.observe(p)
		if p.err == nil || !time.Now().Before(final) {
			break
		}
		time.Sleep(time.Second)
	}
	if err := o.verdict(); err != nil {
		t.Fatalf("API server %s with the plugin stopped: %v\n%s", minor, err, h.Logs(context.Background()))
	}
}

// finalProbeWindow bounds the final /readyz probe of the outage check.
const finalProbeWindow = 15 * time.Second

// readyzProbe is one answer to GET /readyz?verbose, or the error instead.
type readyzProbe struct {
	code int
	body []byte
	err  error
}

// probeReadyz asks /readyz?verbose once, bounded to 5 seconds.
func (h *Harness) probeReadyz(ctx context.Context) readyzProbe {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	code, body, err := h.get(ctx, "/readyz?verbose")
	return readyzProbe{code: code, body: body, err: err}
}

// outageCheck folds the /readyz answers of an outage window. lastKMS is
// true only while the latest probe answered and named a failed KMS check:
// an error clears it, so failures to answer never extend an old one.
type outageCheck struct {
	ready, sawKMS, lastKMS bool
	last                   string
}

func (o *outageCheck) observe(p readyzProbe) {
	switch {
	case p.err != nil:
		o.lastKMS = false
		o.last = p.err.Error()
	case p.code == http.StatusOK:
		o.ready = true
		o.lastKMS = false
		o.last = "200 ready"
	default:
		o.lastKMS = kmsFailed(p.body)
		o.sawKMS = o.sawKMS || o.lastKMS
		o.last = fmt.Sprintf("%d %s", p.code, strings.TrimSpace(string(p.body)))
	}
}

// verdict is nil when the API server was never ready and the last probe
// answered with a failed KMS check.
func (o *outageCheck) verdict() error {
	switch {
	case o.ready:
		return errors.New("became ready")
	case !o.lastKMS:
		return fmt.Errorf("the final /readyz probe did not name a failed KMS check (KMS failure seen in the window: %v; last: %s)", o.sawKMS, o.last)
	}
	return nil
}

// kmsFailed reports whether a verbose /readyz body names a failed KMS check.
func kmsFailed(body []byte) bool {
	for _, line := range strings.Split(string(body), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), kmsCheckFailed) {
			return true
		}
	}
	return false
}

// TestKMSFailed_OnlyAKMSCheck holds the outage check to a failure of the KMS
// provider: another failing check, a passing KMS check or an empty answer
// does not count.
func TestKMSFailed_OnlyAKMSCheck(t *testing.T) {
	for _, c := range []struct {
		name string
		body string
		want bool
	}{
		{"one provider", "[+]ping ok\n[-]kms-provider-0 failed: reason withheld\nreadyz check failed", true},
		{"reloading providers", "[+]etcd ok\n[-]kms-providers failed: reason withheld\n", true},
		{"kms ok, etcd failing", "[-]etcd failed: reason withheld\n[+]kms-provider-0 ok\n", false},
		{"other check failing", "[-]poststarthook/rbac/bootstrap-roles failed: not finished\n", false},
		{"empty", "", false},
	} {
		if got := kmsFailed([]byte(c.body)); got != c.want {
			t.Errorf("%s: kmsFailed = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestOutageCheck_FinalProbeMustNameKMS holds the outage check to its last
// answer: a KMS failure followed only by errors, an answer naming another
// check, or a ready answer anywhere fails it.
func TestOutageCheck_FinalProbeMustNameKMS(t *testing.T) {
	kms := readyzProbe{code: http.StatusInternalServerError, body: []byte("[-]kms-provider-0 failed: reason withheld\n")}
	other := readyzProbe{code: http.StatusInternalServerError, body: []byte("[-]etcd failed: reason withheld\n")}
	timeout := readyzProbe{err: context.DeadlineExceeded}
	ready := readyzProbe{code: http.StatusOK, body: []byte("ok")}
	for _, c := range []struct {
		name   string
		probes []readyzProbe
		pass   bool
	}{
		{"kms failed throughout", []readyzProbe{kms, kms, kms}, true},
		{"errors, then kms", []readyzProbe{timeout, kms, timeout, kms}, true},
		{"kms, then only errors", []readyzProbe{kms, timeout, timeout}, false},
		{"kms, then another check", []readyzProbe{kms, other}, false},
		{"only errors", []readyzProbe{timeout, timeout}, false},
		{"ready once", []readyzProbe{kms, ready, kms}, false},
	} {
		var o outageCheck
		for _, p := range c.probes {
			o.observe(p)
		}
		if err := o.verdict(); (err == nil) != c.pass {
			t.Errorf("%s: verdict = %v, want pass %v", c.name, err, c.pass)
		}
	}
}

// restart restarts the API server container; etcd keeps its data.
func (h *Harness) restart(ctx context.Context, t *testing.T) {
	t.Helper()
	if _, err := docker(ctx, "restart", h.api); err != nil {
		t.Fatalf("restart the API server: %v", err)
	}
}

func (h *Harness) do(ctx context.Context, method, path string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, h.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, b, err
}

func (h *Harness) createSecret(ctx context.Context, t *testing.T, name, value string) {
	t.Helper()
	body, err := json.Marshal(map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata":   map[string]string{"name": name},
		"data":       map[string][]byte{"value": []byte(value)},
	})
	if err != nil {
		t.Fatal(err)
	}
	code, resp, err := h.do(ctx, http.MethodPost, "/api/v1/namespaces/default/secrets", body)
	if err != nil {
		t.Fatalf("create Secret %s: %v", name, err)
	}
	if code != http.StatusCreated {
		t.Fatalf("create Secret %s: %d %s", name, code, strings.TrimSpace(string(resp)))
	}
}

func (h *Harness) mustReadSecret(ctx context.Context, t *testing.T, name, want string) {
	t.Helper()
	code, resp, err := h.do(ctx, http.MethodGet, "/api/v1/namespaces/default/secrets/"+name, nil)
	if err != nil {
		t.Fatalf("read Secret %s: %v", name, err)
	}
	if code != http.StatusOK {
		t.Fatalf("read Secret %s: %d %s", name, code, strings.TrimSpace(string(resp)))
	}
	var s struct {
		Data map[string][]byte `json:"data"`
	}
	if err := json.Unmarshal(resp, &s); err != nil {
		t.Fatalf("decode Secret %s: %v", name, err)
	}
	if got := string(s.Data["value"]); got != want {
		t.Fatalf("Secret %s reads %q, want %q", name, got, want)
	}
}

// writeUntilKeyID writes new Secrets until the API server seals one under
// keyID, and returns that Secret's name.
func (h *Harness) writeUntilKeyID(ctx context.Context, t *testing.T, prefix, value, keyID string) string {
	t.Helper()
	deadline := time.Now().Add(keyIDChangeWait)
	var last string
	for i := 0; ; i++ {
		name := fmt.Sprintf("%s-%d", prefix, i)
		h.createSecret(ctx, t, name, value)
		last = h.storedKeyID(ctx, t, name, value)
		if last == keyID {
			h.mustReadSecret(ctx, t, name, value)
			return name
		}
		if time.Now().After(deadline) {
			t.Fatalf("after %s the API server still seals under key_id %q, want %q", keyIDChangeWait, last, keyID)
		}
		time.Sleep(5 * time.Second)
	}
}

// storedKeyID reads the Secret's record from etcd, checks it carries the
// KMS v2 prefix and no clear text, and returns the key_id it was sealed
// under.
func (h *Harness) storedKeyID(ctx context.Context, t *testing.T, name, clear string) string {
	t.Helper()
	raw, err := h.etcdGet(ctx, "/registry/secrets/default/"+name)
	if err != nil {
		t.Fatalf("etcd read of Secret %s: %v", name, err)
	}
	if bytes.Contains(raw, []byte(clear)) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString([]byte(clear)))) {
		t.Fatalf("etcd holds Secret %s in clear text", name)
	}
	if !bytes.HasPrefix(raw, []byte(kmsPrefix)) {
		t.Fatalf("etcd record of Secret %s does not start with %q: %q", name, kmsPrefix, raw[:min(len(raw), 40)])
	}
	keyID, err := encryptedObjectKeyID(raw[len(kmsPrefix):])
	if err != nil {
		t.Fatalf("etcd record of Secret %s: %v", name, err)
	}
	return keyID
}

// encryptedObjectKeyID reads field 2 (keyID) of the API server's KMS v2
// EncryptedObject message.
func encryptedObjectKeyID(b []byte) (string, error) {
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return "", protowire.ParseError(n)
		}
		b = b[n:]
		if num == 2 && typ == protowire.BytesType {
			v, n := protowire.ConsumeBytes(b)
			if n < 0 {
				return "", protowire.ParseError(n)
			}
			return string(v), nil
		}
		n = protowire.ConsumeFieldValue(num, typ, b)
		if n < 0 {
			return "", protowire.ParseError(n)
		}
		b = b[n:]
	}
	return "", errors.New("EncryptedObject carries no keyID")
}

// etcdGet reads one key with the etcdctl of the etcd container.
func (h *Harness) etcdGet(ctx context.Context, key string) ([]byte, error) {
	args, err := docker(ctx, "inspect", "--format", "{{range .Args}}{{println .}}{{end}}", h.etcd)
	if err != nil {
		return nil, err
	}
	var endpoint string
	for _, a := range strings.Split(args, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(a), "--advertise-client-urls="); ok {
			endpoint = v
		}
	}
	if endpoint == "" {
		return nil, errors.New("the etcd container names no client URL")
	}
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "docker", "exec", h.etcd, "/usr/local/bin/etcdctl",
		"--endpoints="+endpoint, "get", "--print-value-only", key)
	cmd.Stdout = &out
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("etcdctl get %s: %w: %s", key, err, strings.TrimSpace(stderr.String()))
	}
	v := bytes.TrimSuffix(out.Bytes(), []byte("\n"))
	if len(v) == 0 {
		return nil, fmt.Errorf("etcd has no key %s", key)
	}
	return v, nil
}
