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
	bin := filepath.Join(t.TempDir(), "xkmsd")
	build := exec.Command("go", "build", "-buildvcs=false",
		"-tags", strings.Join(tags, ","), "-o", bin, "./cmd/xkmsd")
	build.Dir = repoRoot
	build.Env = append(os.Environ(), "CGO_ENABLED=1")
	if msg, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build xkmsd -tags %v: %v\n%s", tags, err, msg)
	}
	return bin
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
	certPEM, err := os.ReadFile(filepath.Join(storage, "unified-tls", "cert.pem")) //nolint:gosec // test-owned temp dir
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
	return &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12},
		},
	}, nil
}

// TestCoreProfile_StartsAndRefusesOptional builds xkmsd with only the
// Makefile's CORE_TAGS (make build-core) and proves the core binary starts
// and answers /health, and that a configuration naming a backend outside the
// core (pkcs11) is refused, once the node is initialised and unsealed and
// its backends load, as not compiled in (naming -tags pkcs11) rather than
// with a panic (#2795).
func TestCoreProfile_StartsAndRefusesOptional(t *testing.T) {
	tags := coreTags(t)
	for _, tag := range tags {
		if tag == "pkcs11" {
			t.Fatalf("CORE_TAGS %v carries pkcs11, which this test needs outside the core", tags)
		}
	}
	bin := buildCoreXkmsd(t, tags)

	t.Run("starts and answers health", func(t *testing.T) {
		dir := t.TempDir()
		port := freePort(t)
		cfg := writeCoreConfig(t, dir, port, "", "")
		logPath := filepath.Join(dir, "xkmsd.log")
		logFile, err := os.Create(logPath) //nolint:gosec // test-owned temp dir
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = logFile.Close() }()
		cmd := exec.Command(bin, "-config", cfg)
		cmd.Dir = dir
		cmd.Stdout, cmd.Stderr = logFile, logFile
		if err := cmd.Start(); err != nil {
			t.Fatalf("start xkmsd: %v", err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		logTail := func() string {
			data, _ := os.ReadFile(logPath) //nolint:gosec // test-owned temp dir
			if len(data) > 4096 {
				data = data[len(data)-4096:]
			}
			return string(data)
		}
		stopped := false
		defer func() {
			if !stopped {
				_ = cmd.Process.Kill()
				<-exited
			}
		}()

		url := fmt.Sprintf("https://127.0.0.1:%d/health", port)
		deadline := time.Now().Add(coreHealthWait)
		var status int
		var body string
		for status == 0 {
			if time.Now().After(deadline) {
				t.Fatalf("core xkmsd did not answer %s within %s\n%s", url, coreHealthWait, logTail())
			}
			select {
			case err := <-exited:
				stopped = true
				t.Fatalf("core xkmsd exited before answering /health: %v\n%s", err, logTail())
			case <-time.After(500 * time.Millisecond):
			}
			client, err := coreDaemonClient(filepath.Join(dir, "storage"))
			if err != nil {
				continue
			}
			resp, err := client.Get(url)
			if err != nil {
				continue
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			status, body = resp.StatusCode, string(raw)
		}
		// A fresh node waits sealed for its operator: /health answers 503
		// SEALED until unsealed, 200 after.
		if status != http.StatusOK && (status != http.StatusServiceUnavailable || !strings.Contains(body, "SEALED")) {
			t.Fatalf("/health = %d %s, want 200 or 503 SEALED", status, body)
		}

		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			t.Fatalf("signal xkmsd: %v", err)
		}
		select {
		case err := <-exited:
			stopped = true
			if err != nil {
				t.Fatalf("core xkmsd exit after SIGTERM: %v\n%s", err, logTail())
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("core xkmsd did not stop within 30s of SIGTERM\n%s", logTail())
		}
	})

	t.Run("refuses pkcs11 as not compiled in", func(t *testing.T) {
		dir := t.TempDir()
		port := freePort(t)
		pkcs11 := "  pkcs11:\n    enabled: true\n    library: \"/nonexistent/libpkcs11.so\"\n    token: \"core\"\n"
		cfg := writeCoreConfig(t, dir, port, "pkcs11", pkcs11)
		storage := filepath.Join(dir, "storage")

		// Backends load only once the barrier is open, so the node is
		// initialised with the core binary's own init ceremony first.
		initCtx, initCancel := context.WithTimeout(context.Background(), coreHealthWait)
		defer initCancel()
		initCmd := exec.CommandContext(initCtx, bin, "init", "-config", cfg,
			"-so-pin", coreSOPin, "-data-dir", filepath.Join(dir, "data"), "-hostname", "localhost")
		initCmd.Dir = dir
		if out, err := initCmd.CombinedOutput(); err != nil {
			t.Fatalf("core xkmsd init: %v\n%s", err, out)
		}

		logPath := filepath.Join(dir, "xkmsd.log")
		logFile, err := os.Create(logPath) //nolint:gosec // test-owned temp dir
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = logFile.Close() }()
		cmd := exec.Command(bin, "-config", cfg)
		cmd.Dir = dir
		cmd.Stdout, cmd.Stderr = logFile, logFile
		if err := cmd.Start(); err != nil {
			t.Fatalf("start xkmsd: %v", err)
		}
		exited := make(chan error, 1)
		go func() { exited <- cmd.Wait() }()
		stopped := false
		defer func() {
			if !stopped {
				_ = cmd.Process.Kill()
				<-exited
			}
		}()
		logText := func() string {
			data, _ := os.ReadFile(logPath) //nolint:gosec // test-owned temp dir
			return string(data)
		}

		body, err := json.Marshal(map[string][]byte{"secret": []byte(coreSOPin)})
		if err != nil {
			t.Fatal(err)
		}
		url := fmt.Sprintf("https://127.0.0.1:%d/v1/barrier/unseal", port)
		deadline := time.Now().Add(coreHealthWait)
		var exitErr error
	unseal:
		for {
			if time.Now().After(deadline) {
				t.Fatalf("core xkmsd naming pkcs11 neither took the unseal nor exited within %s\n%s", coreHealthWait, logText())
			}
			select {
			case exitErr = <-exited:
				stopped = true
				break unseal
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
				t.Fatalf("sealed-window unseal answered %d %s, want 204\n%s", resp.StatusCode, raw, logText())
			}
			break
		}
		if !stopped {
			select {
			case exitErr = <-exited:
				stopped = true
			case <-time.After(coreHealthWait):
				t.Fatalf("core xkmsd naming pkcs11 did not exit within %s of the unseal\n%s", coreHealthWait, logText())
			}
		}

		out := logText()
		if exitErr == nil {
			t.Fatalf("core xkmsd accepted a configuration naming pkcs11\n%s", out)
		}
		if strings.Contains(out, "panic:") || strings.Contains(out, "goroutine ") {
			t.Fatalf("core xkmsd panicked on a configuration naming pkcs11\n%s", out)
		}
		// The refusal names pkcs11 as not compiled in together with the build
		// tag that would compile it in, and the daemon fails to start.
		for _, want := range []string{
			"PKCS#11 backend enabled in config but not compiled in",
			"-tags pkcs11",
			"Failed to create server",
		} {
			if !strings.Contains(out, want) {
				t.Fatalf("core xkmsd refusal lacks %q\n%s", want, out)
			}
		}
	})
}
