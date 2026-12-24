package buildgates

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// coreHealthWait bounds the wait for a core xkmsd to answer /health.
const coreHealthWait = 60 * time.Second

// coreSOPin is the throwaway passphrase the test initialises and unseals its
// temp-dir node with.
const coreSOPin = "core-profile-test-passphrase"

// coreTags reads the named core tag set from the Makefile (make
// print-core-tags), the one place it is declared.
func coreTags(t *testing.T) []string {
	t.Helper()
	cmd := exec.Command("make", "-s", "--no-print-directory", "-C", repoRoot, "print-core-tags")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make print-core-tags: %v", err)
	}
	tags := strings.Fields(string(out))
	if len(tags) == 0 {
		t.Fatal("make print-core-tags printed no tags")
	}
	return tags
}

// buildCoreXkmsd links xkmsd with exactly the core tag set.
func buildCoreXkmsd(t *testing.T, tags []string) string {
	t.Helper()
	binDir := t.TempDir()
	// The extra GO_BUILD_TAGS tag is what ci-template passes to every stage:
	// build-core must not let it into the core binaries.
	build := exec.Command("make", "-s", "--no-print-directory", "-C", repoRoot,
		"build-core", "BIN_DIR="+binDir, "GO_BUILD_TAGS="+coreExtraTag)
	build.Env = append(os.Environ(), "CGO_ENABLED=1")
	if msg, err := build.CombinedOutput(); err != nil {
		t.Fatalf("make build-core GO_BUILD_TAGS=%s: %v\n%s", coreExtraTag, err, msg)
	}
	xkmsd := filepath.Join(binDir, "xkmsd")
	if got := binaryTags(t, xkmsd); !sameTagSet(got, tags) {
		t.Fatalf("make build-core built xkmsd with tags %v, want exactly the core set %v", got, tags)
	}
	// The pure-Go xkmsctl adds gms_pure_go to the core set, and nothing else.
	if got, want := binaryTags(t, filepath.Join(binDir, "xkmsctl")), append(append([]string{}, tags...), "gms_pure_go"); !sameTagSet(got, want) {
		t.Fatalf("make build-core built xkmsctl with tags %v, want exactly %v", got, want)
	}
	return xkmsd
}

// coreExtraTag is the optional tag the build gate passes as GO_BUILD_TAGS to
// make build-core, which must leave it out of the core binaries.
const coreExtraTag = "pkcs11"

// coreStartedLine is the line xkmsd logs once Server.New has returned and
// Server.Start has started every server.
const coreStartedLine = "All servers started successfully"

// binaryTags returns the build tags go recorded in bin.
func binaryTags(t *testing.T, bin string) []string {
	t.Helper()
	out, err := exec.Command("go", "version", "-m", bin).Output()
	if err != nil {
		t.Fatalf("go version -m %s: %v", bin, err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && fields[0] == "build" && strings.HasPrefix(fields[1], "-tags=") {
			return strings.FieldsFunc(strings.TrimPrefix(fields[1], "-tags="), func(r rune) bool { return r == ',' || r == ' ' })
		}
	}
	return nil
}

// sameTagSet reports whether got and want hold the same tags, in any order.
func sameTagSet(got, want []string) bool {
	set := make(map[string]bool, len(want))
	for _, tag := range want {
		set[tag] = true
	}
	seen := make(map[string]bool, len(got))
	for _, tag := range got {
		if !set[tag] {
			return false
		}
		seen[tag] = true
	}
	return len(seen) == len(set)
}

// freePort reserves and releases a loopback TCP port.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	return port
}

// writeCoreConfig writes the smallest configuration xkmsd accepts (TLS,
// mTLS auth, a passphrase barrier and a CA are mandatory) with the software
// backend. extraBackend, when set, is added under backends: and made the
// default backend.
func writeCoreConfig(t *testing.T, dir string, port int, extraName, extraBackend string) string {
	t.Helper()
	defaultBackend := "software"
	if extraName != "" {
		defaultBackend = extraName
	}
	content := fmt.Sprintf(`
server:
  host: "127.0.0.1"
  rest_port: %d

protocols:
  unix: false
  rest: true
  grpc: false
  quic: false
  mcp: false

logging:
  level: "info"
  format: "json"

tls:
  enabled: true
  server_cn: "localhost"
  client_auth: "verify"

auth:
  enabled: true
  type: "mtls"

datastore:
  engine: "pebble"
  mode: "standalone"
  path: %q

default_backend: %q

backends:
%s  software:
    enabled: true
    path: %q

barrier:
  enabled: true
  strategy: "passphrase"
  sealed_window_timeout: "2m"

# The backend PIN is stored under the barrier, so a PKCS#11 backend's
# PIN strategy (auto -> sealed) matches its storage.
credentials:
  seal_strategy: "barrier"

ca:
  identity:
    - subject:
        cn: "core profile test CA"
        organization: "go-xkms"
      valid: 10
      keys:
        - algorithm: "ECDSA"
          ecc:
            curve: "P-256"
          hash: "SHA-256"
          key-type: "CA"
      keystore-type: "software"
      is-root: true
  selected-ca: 0
  default-validity-days: 365
`, port, filepath.Join(dir, "storage"), defaultBackend, extraBackend, filepath.Join(dir, "software"))
	path := filepath.Join(dir, "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// coreDaemonClient trusts the certificate the daemon wrote to its storage
// directory, so the probe verifies the server like any client.
func coreDaemonClient(storage string) (*http.Client, error) {
	certPEM, err := os.ReadFile(filepath.Join(storage, "unified-tls", "cert.pem"))
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, errors.New("daemon cert.pem holds no PEM block")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse daemon certificate: %w", err)
	}
	var name string
	switch {
	case len(leaf.DNSNames) > 0:
		name = leaf.DNSNames[0]
	case len(leaf.IPAddresses) > 0:
		name = leaf.IPAddresses[0].String()
	default:
		return nil, errors.New("daemon certificate names no DNS or IP SAN")
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	// Once unsealed, the daemon swaps in a CA-issued certificate and writes
	// the CA bundle that verifies it beside the bootstrap certificate.
	if bundle, err := os.ReadFile(filepath.Join(storage, "unified-tls", "ca-bundle.pem")); err == nil {
		pool.AppendCertsFromPEM(bundle)
	}
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12},
		},
	}, nil
}

// coreChildEnv is the caller's environment without any XKMS_* variable: the
// config loader lets XKMS_DATASTORE_PATH, XKMS_CONFIG and the rest override
// the fixture YAML, so an inherited one could point init or the daemon at a
// directory outside the test's temporary directory.
func coreChildEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "XKMS_") {
			env = append(env, kv)
		}
	}
	return env
}

// runCoreInit runs the core binary's init ceremony from cfg, with dir/data as
// the data directory, and returns its output.
func runCoreInit(bin, cfg, dir string) ([]byte, error) {
	initCtx, initCancel := context.WithTimeout(context.Background(), coreHealthWait)
	defer initCancel()
	initCmd := exec.CommandContext(initCtx, bin, "init", "-config", cfg,
		"-so-pin", coreSOPin, "-data-dir", filepath.Join(dir, "data"), "-hostname", "localhost")
	initCmd.Dir = dir
	initCmd.Env = coreChildEnv()
	return initCmd.CombinedOutput()
}

// initCoreNode initialises a node with the core binary's own init ceremony,
// so the daemon can be unsealed with coreSOPin.
func initCoreNode(t *testing.T, bin, cfg, dir string) {
	t.Helper()
	if out, err := runCoreInit(bin, cfg, dir); err != nil {
		t.Fatalf("core xkmsd init: %v\n%s", err, out)
	}
}

// coreDaemon is a running core xkmsd, killed at test end unless it stopped.
type coreDaemon struct {
	cmd     *exec.Cmd
	exited  chan error
	exitErr error
	stopped bool
	logPath string
}

func (d *coreDaemon) logText() string {
	data, _ := os.ReadFile(d.logPath)
	return string(data)
}

// startCoreDaemon starts bin on cfg with its output in dir/xkmsd.log.
func startCoreDaemon(t *testing.T, bin, cfg, dir string) *coreDaemon {
	t.Helper()
	d := &coreDaemon{exited: make(chan error, 1), logPath: filepath.Join(dir, "xkmsd.log")}
	logFile, err := os.Create(d.logPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = logFile.Close() })
	d.cmd = exec.Command(bin, "-config", cfg)
	d.cmd.Dir = dir
	d.cmd.Env = coreChildEnv()
	d.cmd.Stdout, d.cmd.Stderr = logFile, logFile
	if err := d.cmd.Start(); err != nil {
		t.Fatalf("start xkmsd: %v", err)
	}
	go func() { d.exited <- d.cmd.Wait() }()
	t.Cleanup(func() {
		if !d.stopped {
			_ = d.cmd.Process.Kill()
			<-d.exited
		}
	})
	return d
}

// unsealCoreDaemon sends the passphrase to the sealed-window listener until it
// answers 204. It reports false when the daemon exits first.
func unsealCoreDaemon(t *testing.T, d *coreDaemon, storage string, port int) bool {
	t.Helper()
	body, err := json.Marshal(map[string][]byte{"secret": []byte(coreSOPin)})
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("https://127.0.0.1:%d/v1/barrier/unseal", port)
	deadline := time.Now().Add(coreHealthWait)
	for {
		if time.Now().After(deadline) {
			t.Fatalf("core xkmsd did not take the unseal within %s\n%s", coreHealthWait, d.logText())
		}
		select {
		case d.exitErr = <-d.exited:
			d.stopped = true
			return false
		case <-time.After(250 * time.Millisecond):
		}
		client, err := coreDaemonClient(storage)
		if err != nil {
			continue
		}
		resp, err := client.Post(url, "application/json", bytes.NewReader(body))
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("sealed-window unseal answered %d %s, want 204\n%s", resp.StatusCode, raw, d.logText())
		}
		return true
	}
}

// TestCoreProfile_StartsAndRefusesOptional builds xkmsd with only the
// Makefile's CORE_TAGS (make build-core) and proves the core binary starts
// and answers /health, and that a configuration naming a backend outside the
// core (pkcs11) is refused as not compiled in rather than with a panic
// (#2795): by init before it writes anything, and by the daemon of an
// initialised node before any unseal (#3492).
func TestCoreProfile_StartsAndRefusesOptional(t *testing.T) {
	tags := coreTags(t)
	for _, tag := range tags {
		if tag == "pkcs11" {
			t.Fatalf("CORE_TAGS %v carries pkcs11, which this test needs outside the core", tags)
		}
	}
	bin := buildCoreXkmsd(t, tags)

	t.Run("starts, unseals and answers health 200", func(t *testing.T) {
		dir := t.TempDir()
		port := freePort(t)
		cfg := writeCoreConfig(t, dir, port, "", "")
		initCoreNode(t, bin, cfg, dir)
		d := startCoreDaemon(t, bin, cfg, dir)
		storage := filepath.Join(dir, "storage")

		if !unsealCoreDaemon(t, d, storage, port) {
			t.Fatalf("core xkmsd exited before taking the unseal: %v\n%s", d.exitErr, d.logText())
		}

		// The unsealed node finishes Server.New (software backend included),
		// starts its servers and serves /health 200 from the running daemon.
		// /health can answer before Server.New returns, so the daemon's own
		// started line comes first, and only a request sent after it counts.
		deadline := time.Now().Add(coreHealthWait)
		for !strings.Contains(d.logText(), coreStartedLine) {
			if time.Now().After(deadline) {
				t.Fatalf("core xkmsd did not log %q within %s of the unseal\n%s", coreStartedLine, coreHealthWait, d.logText())
			}
			select {
			case d.exitErr = <-d.exited:
				d.stopped = true
				t.Fatalf("core xkmsd exited after the unseal: %v\n%s", d.exitErr, d.logText())
			case <-time.After(500 * time.Millisecond):
			}
		}
		url := fmt.Sprintf("https://127.0.0.1:%d/health", port)
		var status int
		var last string
		for status != http.StatusOK {
			if time.Now().After(deadline) {
				t.Fatalf("running core xkmsd did not answer %s 200 within %s of the unseal (last: %s)\n%s", url, coreHealthWait, last, d.logText())
			}
			select {
			case d.exitErr = <-d.exited:
				d.stopped = true
				t.Fatalf("core xkmsd exited after the unseal: %v\n%s", d.exitErr, d.logText())
			case <-time.After(500 * time.Millisecond):
			}
			// Every attempt starts from no status: a failed handshake or GET
			// never leaves an earlier 200 standing.
			status = 0
			client, err := coreDaemonClient(storage)
			if err != nil {
				last = err.Error()
				continue
			}
			resp, err := client.Get(url)
			if err != nil {
				last = err.Error()
				continue
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			status, last = resp.StatusCode, fmt.Sprintf("%d %s", resp.StatusCode, raw)
		}

		if err := d.cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("signal xkmsd: %v", err)
		}
		select {
		case err := <-d.exited:
			d.stopped = true
			if err != nil {
				t.Fatalf("core xkmsd exit after SIGTERM: %v\n%s", err, d.logText())
			}
			if out := d.logText(); !strings.Contains(out, "Server stopped successfully") {
				t.Fatalf("core xkmsd did not stop the running server cleanly\n%s", out)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("core xkmsd did not stop within 30s of SIGTERM\n%s", d.logText())
		}
	})

	t.Run("refuses pkcs11 as not compiled in before any unseal", func(t *testing.T) {
		dir := t.TempDir()
		port := freePort(t)
		pkcs11 := "  pkcs11:\n    enabled: true\n    library: \"/nonexistent/libpkcs11.so\"\n    token: \"core\"\n"
		cfg := writeCoreConfig(t, dir, port, "pkcs11", pkcs11)
		requireCorePKCS11Refusal(t, bin, cfg, dir, port, "pkcs11")
	})

	t.Run("refuses an rng pkcs11 fallback as not compiled in before any unseal", func(t *testing.T) {
		dir := t.TempDir()
		port := freePort(t)
		cfg := writeCoreConfig(t, dir, port, "", "")
		// Config.Validate accepts the fallback in any case; the PIN is a
		// credential reference the backend-PIN step would wait to resolve.
		rng := "\nrng:\n  mode: \"software\"\n  fallback_mode: \"PKCS11\"\n  pkcs11:\n    module: \"/nonexistent/libpkcs11.so\"\n    pin_required: true\n    pin: \"credential://rng-pin\"\n"
		f, err := os.OpenFile(cfg, os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteString(rng); err != nil {
			t.Fatal(err)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		requireCorePKCS11Refusal(t, bin, cfg, dir, port, "an rng pkcs11 fallback")
	})
}

// requireCoreInitRefusesPKCS11 runs init from cfg, which names PKCS#11, and
// requires it to fail with an error naming the backend and its build tag, and
// to leave nothing in the data directory or the datastore.
func requireCoreInitRefusesPKCS11(t *testing.T, bin, cfg, dir, what string) {
	t.Helper()
	raw, err := runCoreInit(bin, cfg, dir)
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("core xkmsd init naming %s: %v, want exit status 1\n%s", what, err, raw)
	}
	// The JSON log escapes the quotes of the error text.
	out := strings.ReplaceAll(string(raw), `\"`, `"`)
	for _, want := range []string{
		`backend "pkcs11" is not compiled into this binary`,
		`build tag "pkcs11"`,
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("core xkmsd init refusal of %s lacks %q\n%s", what, want, out)
		}
	}
	for _, name := range []string{"data", "storage"} {
		entries, err := os.ReadDir(filepath.Join(dir, name))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("read the %s directory after the refused init: %v", name, err)
		}
		if len(entries) != 0 {
			t.Fatalf("core xkmsd init naming %s left %v in the %s directory", what, entries, name)
		}
	}
}

// requireCorePKCS11Refusal requires init to refuse cfg, which names PKCS#11.
// It then initializes the node from the same configuration without PKCS#11,
// starts the core daemon on that node with cfg and, sending no unseal,
// requires it to exit at once with the not-compiled-in refusal for PKCS#11.
func requireCorePKCS11Refusal(t *testing.T, bin, cfg, dir string, port int, what string) {
	t.Helper()
	requireCoreInitRefusesPKCS11(t, bin, cfg, dir, what)

	named, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	// writeCoreConfig writes to the path of cfg, so cfg is put back after init.
	initCoreNode(t, bin, writeCoreConfig(t, dir, port, "", ""), dir)
	if err := os.WriteFile(cfg, named, 0o600); err != nil {
		t.Fatal(err)
	}
	d := startCoreDaemon(t, bin, cfg, dir)

	// No unseal is sent: the refusal needs only the configuration and
	// the build tags, so an unattended restart reports it at once
	// instead of waiting on the sealed window.
	select {
	case d.exitErr = <-d.exited:
		d.stopped = true
	case <-time.After(coreHealthWait):
		t.Fatalf("core xkmsd naming %s did not exit within %s without an unseal\n%s", what, coreHealthWait, d.logText())
	}

	out := d.logText()
	if d.exitErr == nil {
		t.Fatalf("core xkmsd accepted a configuration naming %s\n%s", what, out)
	}
	if strings.Contains(out, "panic:") || strings.Contains(out, "goroutine ") {
		t.Fatalf("core xkmsd panicked on a configuration naming %s\n%s", what, out)
	}
	// The refusal names pkcs11 as not compiled in together with the build
	// tag that would compile it in, and the daemon fails to start.
	for _, want := range []string{
		"backend not compiled in: PKCS#11",
		"-tags pkcs11",
		"Failed to create server",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("core xkmsd refusal lacks %q\n%s", want, out)
		}
	}
}

// TestCoreProfile_ChildEnvDropsXKMS proves the init and daemon child
// processes inherit no XKMS_* variable that could redirect the datastore or
// the config away from the test's temporary directory.
func TestCoreProfile_ChildEnvDropsXKMS(t *testing.T) {
	outside := t.TempDir()
	t.Setenv("XKMS_DATASTORE_PATH", outside)
	t.Setenv("XKMS_CONFIG", filepath.Join(outside, "xkms.yaml"))
	t.Setenv("CORE_PROFILE_KEEP", "1")
	var kept bool
	for _, kv := range coreChildEnv() {
		if strings.HasPrefix(kv, "XKMS_") {
			t.Fatalf("child environment carries %q", kv)
		}
		if kv == "CORE_PROFILE_KEEP=1" {
			kept = true
		}
	}
	if !kept {
		t.Fatal("child environment dropped a variable outside XKMS_*")
	}
}
