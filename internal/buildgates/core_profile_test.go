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

// coreWaitMax bounds one wait on a core xkmsd process. init syncs its storage
// about 140 times and a start a few hundred times, one after the other, so a
// disk that takes seconds for a sync needs minutes for either. The bound only
// keeps one hung process from using up the package's time.
const coreWaitMax = 10 * time.Minute

// coreWaitReserve is the time a wait leaves before the test binary's own
// deadline, for the failure text and the cleanup.
const coreWaitReserve = time.Minute

// coreWait is the limit of one wait on a core xkmsd process.
type coreWait struct {
	ctx   context.Context
	limit time.Duration
}

// newCoreWait starts a wait that ends after coreWaitMax, or coreWaitReserve
// before the test binary's deadline when that comes first.
func newCoreWait(t *testing.T) *coreWait {
	t.Helper()
	limit := coreWaitMax
	if deadline, ok := t.Deadline(); ok {
		limit = coreWaitLimit(time.Until(deadline))
	}
	return newCoreWaitFor(t, limit)
}

// newCoreWaitFor starts a wait that ends after limit.
func newCoreWaitFor(t *testing.T, limit time.Duration) *coreWait {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	t.Cleanup(cancel)
	return &coreWait{ctx: ctx, limit: limit}
}

// coreWaitLimit is the limit of a wait that starts with remaining left before
// the test binary's deadline.
func coreWaitLimit(remaining time.Duration) time.Duration {
	return max(0, min(coreWaitMax, remaining-coreWaitReserve))
}

// coreLimitError reports a wait that reached its limit while the process
// still ran, as opposed to a process that failed.
type coreLimitError struct {
	limit time.Duration
}

func (e *coreLimitError) Error() string {
	return fmt.Sprintf("reached the limit of %s while the process still ran", e.limit.Round(time.Millisecond))
}

// coreExitError reports a daemon that exited by itself during a wait.
type coreExitError struct {
	err error
}

func (e *coreExitError) Error() string {
	return fmt.Sprintf("the process exited: %v", e.err)
}

func (e *coreExitError) Unwrap() error { return e.err }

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
  # No window timeout: it also bounds the boot after the unseal, and the
  # test's own waits end a daemon that hangs.
  sealed_window_timeout: "0"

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

// coreCommandError tells a command that w's limit ended from one that failed:
// err is the result of a command run under w's context. A command that exited
// with a status of its own failed, also when the limit passed meanwhile; one
// that was killed, or never started, once the limit had passed reached it.
func coreCommandError(w *coreWait, err error) error {
	if err == nil || w.ctx.Err() == nil {
		return err
	}
	var exit *exec.ExitError
	if errors.As(err, &exit) && exit.Exited() {
		return err
	}
	return &coreLimitError{limit: w.limit}
}

// runCoreCommand runs cmd to its end and returns its output. The context of
// cmd is w's, so a process that reaches the limit is killed.
func runCoreCommand(w *coreWait, cmd *exec.Cmd) ([]byte, error) {
	out, err := cmd.CombinedOutput()
	return out, coreCommandError(w, err)
}

// runCoreInit runs the core binary's init ceremony from cfg, with dir/data as
// the data directory, and returns its output.
func runCoreInit(t *testing.T, bin, cfg, dir string) ([]byte, error) {
	t.Helper()
	w := newCoreWait(t)
	initCmd := exec.CommandContext(w.ctx, bin, "init", "-config", cfg,
		"-so-pin", coreSOPin, "-data-dir", filepath.Join(dir, "data"), "-hostname", "localhost")
	initCmd.Dir = dir
	initCmd.Env = coreChildEnv()
	return runCoreCommand(w, initCmd)
}

// initCoreNode initialises a node with the core binary's own init ceremony,
// so the daemon can be unsealed with coreSOPin.
func initCoreNode(t *testing.T, bin, cfg, dir string) {
	t.Helper()
	if out, err := runCoreInit(t, bin, cfg, dir); err != nil {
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

// pause waits for interval, or until the daemon exits when interval is zero.
// It returns a *coreExitError as soon as the daemon exits by itself and a
// *coreLimitError when w ends first.
func (d *coreDaemon) pause(w *coreWait, interval time.Duration) error {
	var next <-chan time.Time
	if interval > 0 {
		next = time.After(interval)
	}
	select {
	case d.exitErr = <-d.exited:
		d.stopped = true
		return &coreExitError{err: d.exitErr}
	case <-w.ctx.Done():
	case <-next:
		if w.ctx.Err() == nil {
			return nil
		}
	}
	// The limit is reached; an exit that came with it is still an exit.
	select {
	case d.exitErr = <-d.exited:
		d.stopped = true
		return &coreExitError{err: d.exitErr}
	default:
		return &coreLimitError{limit: w.limit}
	}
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
// answers 204. It returns an error when the daemon exits or the wait reaches
// its limit first.
func unsealCoreDaemon(t *testing.T, d *coreDaemon, storage string, port int) error {
	t.Helper()
	body, err := json.Marshal(map[string][]byte{"secret": []byte(coreSOPin)})
	if err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("https://127.0.0.1:%d/v1/barrier/unseal", port)
	w := newCoreWait(t)
	for {
		if err := d.pause(w, 250*time.Millisecond); err != nil {
			return err
		}
		client, err := coreDaemonClient(storage)
		if err != nil {
			continue
		}
		// The window closes once it took the unseal, so an answer that a slow
		// disk delays must not be given up and asked for again: only the
		// wait's own limit, or the daemon's exit, ends the request.
		client.Timeout = 0
		req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("sealed-window unseal answered %d %s, want 204\n%s", resp.StatusCode, raw, d.logText())
		}
		return nil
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

		if err := unsealCoreDaemon(t, d, storage, port); err != nil {
			t.Fatalf("core xkmsd did not take the unseal: %v\n%s", err, d.logText())
		}

		// The unsealed node finishes Server.New (software backend included),
		// starts its servers and serves /health 200 from the running daemon.
		// /health can answer before Server.New returns, so the daemon's own
		// started line comes first, and only a request sent after it counts.
		w := newCoreWait(t)
		for !strings.Contains(d.logText(), coreStartedLine) {
			if err := d.pause(w, 500*time.Millisecond); err != nil {
				t.Fatalf("core xkmsd did not log %q after the unseal: %v\n%s", coreStartedLine, err, d.logText())
			}
		}
		url := fmt.Sprintf("https://127.0.0.1:%d/health", port)
		var status int
		var last string
		for status != http.StatusOK {
			if err := d.pause(w, 500*time.Millisecond); err != nil {
				t.Fatalf("running core xkmsd did not answer %s 200 after the unseal: %v (last answer: %s)\n%s", url, err, last, d.logText())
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
		if err := d.pause(newCoreWait(t), 0); !d.stopped {
			t.Fatalf("core xkmsd did not stop after SIGTERM: %v\n%s", err, d.logText())
		}
		if d.exitErr != nil {
			t.Fatalf("core xkmsd exit after SIGTERM: %v\n%s", d.exitErr, d.logText())
		}
		if out := d.logText(); !strings.Contains(out, "Server stopped successfully") {
			t.Fatalf("core xkmsd did not stop the running server cleanly\n%s", out)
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
	raw, err := runCoreInit(t, bin, cfg, dir)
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
	if err := d.pause(newCoreWait(t), 0); !d.stopped {
		t.Fatalf("core xkmsd naming %s did not exit without an unseal: %v\n%s", what, err, d.logText())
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

// TestCoreProfile_LimitToldFromFailure proves that a wait which reached its
// limit says so with its length, and that a process which failed by itself,
// also by a signal, is never reported as a reached limit (#4100).
func TestCoreProfile_LimitToldFromFailure(t *testing.T) {
	const short, long = 100 * time.Millisecond, time.Minute
	requireLimit := func(t *testing.T, err error, reached bool) {
		t.Helper()
		if err == nil {
			t.Fatal("got no error")
		}
		var limitErr *coreLimitError
		if got := errors.As(err, &limitErr); got != reached {
			t.Fatalf("error %q reports a reached limit: %v, want %v", err, got, reached)
		}
		if got := strings.Contains(err.Error(), "reached the limit of "+short.String()); got != reached {
			t.Fatalf("error %q names the limit of %s: %v, want %v", err, short, got, reached)
		}
	}

	for _, tc := range []struct {
		name    string
		script  string
		limit   time.Duration
		reached bool
		want    string
	}{
		{"command killed at the limit", "echo working; exec sleep 60", short, true, ""},
		{"command with an exit error", "echo working; exit 3", long, false, "exit status 3"},
		{"command killed by another", "echo working; kill -KILL $$", long, false, "signal: killed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newCoreWaitFor(t, tc.limit)
			out, err := runCoreCommand(w, exec.CommandContext(w.ctx, "sh", "-c", tc.script))
			requireLimit(t, err, tc.reached)
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q lacks %q", err, tc.want)
			}
			if !tc.reached && string(out) != "working\n" {
				t.Fatalf("output %q, want the command's own", out)
			}
		})
	}

	t.Run("command with an exit error at the limit", func(t *testing.T) {
		w := newCoreWaitFor(t, 0)
		requireLimit(t, coreCommandError(w, exec.Command("sh", "-c", "exit 3").Run()), false)
	})

	t.Run("daemon still running at the limit", func(t *testing.T) {
		d := &coreDaemon{exited: make(chan error, 1)}
		requireLimit(t, d.pause(newCoreWaitFor(t, short), 0), true)
		if d.stopped {
			t.Fatal("a running daemon is marked stopped")
		}
	})

	t.Run("daemon that exited ends every wait", func(t *testing.T) {
		for _, interval := range []time.Duration{0, long} {
			// With no time left the exit is still told from the limit.
			for _, limit := range []time.Duration{0, long} {
				d := &coreDaemon{exited: make(chan error, 1)}
				d.exited <- errors.New("exit status 1")
				requireLimit(t, d.pause(newCoreWaitFor(t, limit), interval), false)
				if !d.stopped || d.exitErr == nil {
					t.Fatalf("exit not recorded: stopped %v, error %v", d.stopped, d.exitErr)
				}
			}
		}
	})

	t.Run("limit stays inside the test deadline", func(t *testing.T) {
		for _, tc := range []struct{ remaining, want time.Duration }{
			{75 * time.Minute, coreWaitMax},
			{5 * time.Minute, 5*time.Minute - coreWaitReserve},
			{coreWaitReserve / 2, 0},
			{-time.Second, 0},
		} {
			if got := coreWaitLimit(tc.remaining); got != tc.want {
				t.Errorf("limit with %s left is %s, want %s", tc.remaining, got, tc.want)
			}
		}
	})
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
