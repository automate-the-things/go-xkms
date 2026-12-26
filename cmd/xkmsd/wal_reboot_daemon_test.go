package main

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
	"net/http/httptrace"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
	qrdbstorage "github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

// Issue #2290, Codex P1 3 on #2291: pkg/server's
// TestWALReboot_BootCompletionFailureIsPrecise proves the post-unseal boot
// failure is a precise QRDBNodeError, but stops there. This drives the
// daemon: a passphrase-sealed node whose pebble WAL holds one corrupt byte
// in a full encfs block is unsealed over the sealed-window listener, boot
// completion fails, and xkmsd must stay up reporting that failure. Today the
// error propagates out of server.New (pkg/server/qrdb_node.go, Stage "sealed
// window") and run() logs "Failed to create server" and returns 1
// (cmd/xkmsd/main.go), so the supervisor restarts xkmsd and the barrier needs
// another unseal: the restart loop. Red until the daemon keeps a failed boot
// up (next slice, docs/plans/2290.md).

const (
	walDaemonPassphrase = "wal-2290-daemon-passphrase"
	walDaemonRecords    = 64
	// walDaemonBootStage is the QRDBNodeError stage serveSealedWindow
	// reports for a boot completion that fails after the unseal.
	walDaemonBootStage = "complete boot after sealed window"
)

// writeWALDaemonConfig writes a compliant node-seal (passphrase barrier,
// local pebble) xkmsd config in the style of writeRunLifecycleConfig, with
// REST on a free loopback port so the sealed-window listener is reachable.
// It returns the config path, the datastore path and the REST port.
func writeWALDaemonConfig(t *testing.T) (string, string, int) {
	t.Helper()
	dir := t.TempDir()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		t.Fatalf("release port: %v", err)
	}
	storage := filepath.Join(dir, "storage")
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

default_backend: "software"

backends:
  software:
    enabled: true
    path: %q

barrier:
  enabled: true
  strategy: "passphrase"
  sealed_window_timeout: "2m"

ca:
  identity:
    - subject:
        cn: "xkmsd wal reboot daemon test CA"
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
`, port, storage, filepath.Join(dir, "software"))
	path := filepath.Join(dir, "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path, storage, port
}

// walDaemonProvision initializes the passphrase barrier on the datastore of
// cfgPath, writes enough records to fill several encfs WAL blocks and stops
// the node cleanly (Close syncs the WAL).
func walDaemonProvision(t *testing.T, cfgPath string) {
	t.Helper()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	ctx := context.Background()
	node, sealRes, err := openDurableInitNode(ctx, cfg, silentLogger())
	if err != nil {
		t.Fatalf("openDurableInitNode: %v", err)
	}
	if err := unsealDurableInitNode(ctx, node, sealRes, "passphrase", []byte(walDaemonPassphrase)); err != nil {
		_ = node.Close()
		t.Fatalf("unsealDurableInitNode: %v", err)
	}
	b := qrdbstorage.NewBackend(node.Client().KV(), qrdbstorage.WithCallContext(node.ServiceContext))
	for i := 0; i < walDaemonRecords; i++ {
		k := fmt.Sprintf("xkms/wal2290/daemon/k%04d", i)
		v := []byte(fmt.Sprintf("daemon-record-%d-%0200d", i, i))
		if err := b.Put(ctx, k, v); err != nil {
			_ = node.Close()
			t.Fatalf("put %s: %v", k, err)
		}
	}
	if err := node.Close(); err != nil {
		t.Fatalf("close provisioned node: %v", err)
	}
}

// walDaemonCorruptInteriorWALBlock flips one byte inside a full encfs WAL
// block ahead of the trailing one, the same deterministic damage as
// walRebootCorruptInteriorWALBlock in pkg/server/wal_reboot_test.go (test
// helpers there are not importable from cmd/xkmsd).
func walDaemonCorruptInteriorWALBlock(t *testing.T, pebbleDir string) {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(pebbleDir, "*.log"))
	if err != nil || len(logs) == 0 {
		t.Fatalf("no WAL in %s: %v", pebbleDir, err)
	}
	f, err := os.OpenFile(logs[len(logs)-1], os.O_RDWR, 0)
	if err != nil {
		t.Fatalf("open WAL: %v", err)
	}
	defer func() {
		if err := f.Close(); err != nil {
			t.Fatalf("close WAL: %v", err)
		}
	}()
	fi, err := f.Stat()
	if err != nil {
		t.Fatalf("stat WAL: %v", err)
	}
	// 133-byte header plus at least two 4124-byte blocks: the middle byte
	// then sits in a full block ahead of the trailing one.
	if fi.Size() <= 133+2*4124 {
		t.Fatalf("the WAL must hold full blocks, size %d", fi.Size())
	}
	off := fi.Size() / 2
	b := make([]byte, 1)
	if _, err := f.ReadAt(b, off); err != nil {
		t.Fatalf("read WAL byte: %v", err)
	}
	b[0] ^= 0xff
	if _, err := f.WriteAt(b, off); err != nil {
		t.Fatalf("write WAL byte: %v", err)
	}
}

// walDaemonTLSConfig trusts the certificate the daemon minted for itself and
// persisted under its datastore (pkg/server/unified_tls.go: unified-tls/
// cert.pem), plus the CA bundle once the daemon has written one, and verifies
// the server against the name in that certificate.
func walDaemonTLSConfig(storage string) (*tls.Config, error) {
	dir := filepath.Join(storage, "unified-tls")
	certPEM, err := os.ReadFile(filepath.Join(dir, "cert.pem")) //nolint:gosec // test-owned temp dir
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
	if bundle, err := os.ReadFile(filepath.Join(dir, "ca-bundle.pem")); err == nil { //nolint:gosec // test-owned temp dir
		pool.AppendCertsFromPEM(bundle)
	}
	return &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}, nil
}

func walDaemonHTTPClient(cfg *tls.Config) *http.Client {
	return &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{TLSClientConfig: cfg},
	}
}

// walDaemonClient builds a client pinned to the daemon's current certificate;
// rebuild it after each daemon start, the certificate may have changed.
func walDaemonClient(t *testing.T, storage string) *http.Client {
	t.Helper()
	cfg, err := walDaemonTLSConfig(storage)
	if err != nil {
		t.Fatalf("load the daemon's certificate: %v", err)
	}
	return walDaemonHTTPClient(cfg)
}

// walDaemonUnsealTimeout bounds the whole sealed-window unseal, waiting for
// the listener and the unseal request itself.
const walDaemonUnsealTimeout = 60 * time.Second

// walDaemonUnseal posts the passphrase to the sealed-window unseal verb,
// retrying until the listener answers or run() returns. An attempt is retried
// only when its request never reached the server.
func walDaemonUnseal(t *testing.T, storage, base string, done <-chan int) {
	t.Helper()
	body, err := json.Marshal(map[string][]byte{"secret": []byte(walDaemonPassphrase)})
	if err != nil {
		t.Fatalf("marshal unseal body: %v", err)
	}
	deadline := time.Now().Add(walDaemonUnsealTimeout)
	for {
		select {
		case rc := <-done:
			t.Fatalf("run() returned %d before the sealed window took the unseal", rc)
		default:
		}
		// The certificate is read on every attempt: the daemon writes it
		// before its listener serves, and may replace one left by provisioning.
		cfg, err := walDaemonTLSConfig(storage)
		if err != nil {
			if time.Now().After(deadline) {
				t.Fatalf("daemon never wrote its certificate: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
			continue
		}
		// The unseal can take seconds on a slow disk (the seal store syncs),
		// so the client waits out the whole unseal deadline: a shorter client
		// timeout gives up while the server still unseals, and the retry then
		// lands on the boot-failure listener that replaced the sealed window.
		client := walDaemonHTTPClient(cfg)
		client.Timeout = time.Until(deadline)
		if client.Timeout <= 0 {
			t.Fatalf("sealed-window listener never answered the unseal before the deadline")
		}
		// The unseal is posted only once the window reports a sealed barrier
		// on its status verb. A listener that accepts connections can still
		// answer the unseal 503 while the barrier behind it is not ready, and
		// a written unseal is never retried; the status verb is safe to ask
		// again, so it is the readiness the helper waits on.
		if ready, why := walDaemonSealedWindowReady(client, base); !ready {
			// The next attempt makes a fresh client: drop this one's idle
			// connection, or each non-ready answer leaves one behind.
			client.CloseIdleConnections()
			if time.Now().After(deadline) {
				t.Fatalf("sealed window never reported a sealed barrier: %s", why)
			}
			time.Sleep(50 * time.Millisecond)
			continue
		}
		// Only an attempt whose request never reached the server is retried:
		// once the request is written, the sealed window may have taken it.
		var wrote bool
		trace := &httptrace.ClientTrace{WroteRequest: func(httptrace.WroteRequestInfo) { wrote = true }}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace),
			http.MethodPost, base+"/v1/barrier/unseal", bytes.NewReader(body))
		if err != nil {
			t.Fatalf("build unseal request: %v", err)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := client.Do(req)
		if err == nil {
			answer, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			// The request was written and answered: never retried. The
			// sealed window always serves the unseal verb (go-qrdb
			// pkg/api/sealedwindow Decide), so a 503 here is
			// handleBarrierUnseal mapping a BarrierUnseal error of class
			// Unavailable (pkg/api/rest/handlers_barrier.go, mapHTTPError),
			// for which go-qrdb documents no retryable refusal code.
			if err := walDaemonUnsealAnswer(resp.StatusCode, answer); err != nil {
				t.Fatal(err)
			}
			return
		}
		client.CloseIdleConnections()
		if wrote {
			t.Fatalf("sealed-window unseal sent but not answered: %v", err)
		}
		if time.Now().After(deadline) {
			t.Fatalf("sealed-window listener never answered the unseal: %v", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// walDaemonSealedWindowReady asks the sealed window's barrier status verb
// once. It is ready only when the status answers 200 with a sealed barrier;
// otherwise why says what it saw, for the failure message at the deadline.
func walDaemonSealedWindowReady(client *http.Client, base string) (ready bool, why string) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/barrier/status", nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return false, err.Error()
	}
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Sprintf("status answered %d %s", resp.StatusCode, raw)
	}
	var state struct {
		Sealed *bool `json:"sealed"`
	}
	if err := json.Unmarshal(raw, &state); err != nil || state.Sealed == nil || !*state.Sealed {
		return false, fmt.Sprintf("status answered 200 %s, want a sealed barrier", raw)
	}
	return true, ""
}

// walDaemonUnsealAnswer checks the answer to a written unseal request: only
// 204 passes. Every other answer, any 503 included, is a failure carrying
// the status and body, so an unseal-path error under load is never hidden
// by a later attempt.
func walDaemonUnsealAnswer(status int, body []byte) error {
	if status == http.StatusNoContent {
		return nil
	}
	return fmt.Errorf("sealed-window unseal answered %d %s, want 204", status, body)
}

// TestDaemon_WALRebootBootFailureKeepsDaemonUp is the daemon-level
// reproduction of the #2290 restart loop: after a post-unseal boot failure
// run() must not return, and the daemon must still answer on its listener
// and report the boot error precisely (stage and sealed state). Since go-qrdb
// v0.59 the standalone node re-seals its barrier on a boot-completion
// failure, as the clustered one does, so the report reads sealed=true: the
// daemon stays up instead of exiting into a restart loop that needs an unseal
// per boot.
func TestDaemon_WALRebootBootFailureKeepsDaemonUp(t *testing.T) {
	walDaemonBootFailureStaysUp(t, `"sealed":true`)
}

// TestDaemon_WALRebootUnresealedBootFailureKeepsDaemonUp covers a
// boot-completion failure that left the barrier unsealed (a node that does
// not re-seal on it): the daemon stays up and reports sealed=false. go-qrdb
// v0.59 re-seals on every such failure, so the test marks the real boot
// failure not re-sealed at the server.New seam.
func TestDaemon_WALRebootUnresealedBootFailureKeepsDaemonUp(t *testing.T) {
	orig := newServer
	newServer = func(cfg *config.Config, opts ...server.Option) (*server.Server, error) {
		srv, err := orig(cfg, opts...)
		var nodeErr *server.QRDBNodeError
		for e := err; errors.As(e, &nodeErr); e = nodeErr.Err {
			if nodeErr.Stage == server.StageBootAfterSealedWindow {
				nodeErr.Resealed = false
				break
			}
		}
		return srv, err
	}
	t.Cleanup(func() { newServer = orig })
	walDaemonBootFailureStaysUp(t, `"sealed":false`)
}

// walDaemonBootFailureStaysUp provisions a daemon, corrupts an interior WAL
// block, unseals, and checks run() survives the boot-completion failure and
// reports it precisely on the barrier status, with the sealed flag wantSealed.
func walDaemonBootFailureStaysUp(t *testing.T, wantSealed string) {
	t.Helper()
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	cfgPath, storage, port := writeWALDaemonConfig(t)
	walDaemonProvision(t, cfgPath)
	walDaemonCorruptInteriorWALBlock(t, filepath.Join(storage, "pebble"))
	setRunArgs(t, "-config", cfgPath)

	done := make(chan int, 1)
	go func() { done <- run() }()
	t.Cleanup(func() { walDaemonStop(t, done) })

	base := fmt.Sprintf("https://127.0.0.1:%d", port)
	walDaemonUnseal(t, storage, base, done)

	// (a) The boot completion that follows the unseal fails on the corrupt
	// WAL block; the daemon must survive it instead of exiting.
	select {
	case rc := <-done:
		done <- rc // let the cleanup see run() has already returned
		t.Fatalf("run() returned %d after the post-unseal boot failure: xkmsd exits "+
			"(\"Failed to create server\", cmd/xkmsd/main.go) and the supervisor restart "+
			"needs another unseal; it must stay up and report the boot error", rc)
	case <-time.After(5 * time.Second):
	}

	// (b) Still answering on its listener with the failed stage; the cause
	// (storage paths included) goes only to the local log, never the body.
	client := walDaemonClient(t, storage)
	resp, err := client.Get(base + "/v1/barrier/status")
	if err != nil {
		t.Fatalf("daemon stopped answering after the boot failure: %v", err)
	}
	raw, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatalf("read barrier status: %v", err)
	}
	status := string(raw)
	for _, want := range []string{walDaemonBootStage, wantSealed} {
		if !strings.Contains(status, want) {
			t.Errorf("barrier status must report the failed boot stage: missing %q in %d %s",
				want, resp.StatusCode, status)
		}
	}
	if strings.Contains(status, "block authentication failed") {
		t.Errorf("barrier status must not expose the boot cause: %d %s", resp.StatusCode, status)
	}
}

// walDaemonStop ends a run() that is still serving via the shutdown path
// (SIGTERM). The test holds its own Notify on SIGTERM for the duration, so
// the signal never takes the default action and kills the test binary even
// if run() has not yet installed its handler.
func walDaemonStop(t *testing.T, done chan int) {
	t.Helper()
	select {
	case <-done:
		return
	default:
	}
	guard := make(chan os.Signal, 1)
	signal.Notify(guard, syscall.SIGTERM)
	defer signal.Stop(guard)
	deadline := time.After(30 * time.Second)
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	for {
		if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
			t.Errorf("send SIGTERM to self: %v", err)
			return
		}
		select {
		case <-done:
			return
		case <-tick.C:
		case <-deadline:
			t.Error("run() did not return after SIGTERM")
			return
		}
	}
}
