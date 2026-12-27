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

package main

// TestRun_FullLifecycleGracefulShutdown drives run() itself (not just the
// serve() seam) end to end: flag/config resolution, the compliance gate,
// server.New with the admin ServiceModule, srv.Start, and a graceful
// shutdown -- triggered by a real SIGTERM delivered to this test process.
// That is safe here specifically because run() (unlike runProcess, which
// main calls) never calls go-qrdb's secure.CatchInterrupt: run()'s own
// setupSignalHandler is an ordinary per-call signal.Notify, so delivering
// SIGTERM cancels only this run()'s shutdown context, exactly as
// TestSetupSignalHandler_SIGTERMCancelsContext already proves for
// setupSignalHandler alone.

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// writeRunLifecycleConfig writes a configuration that clears both
// config.Config.Validate and the secure-by-default ComplianceGaps gate run()
// enforces, with an embedded qrdb node rooted at a temp dir so
// finalizeAdminModule's srv.QRDBClient() requirement is met (mirrors
// newServeTestConfig in serve_test.go, in YAML form since run() loads
// configuration from a file path rather than a *config.Config value).
// Network protocols stay off (Unix socket only), so nothing here binds a
// fixed or even ephemeral TCP port.
func writeRunLifecycleConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	content := `
server:
  host: "127.0.0.1"

protocols:
  unix: true

unix:
  enabled: true
  socket_path: "` + filepath.Join(dir, "xkms.sock") + `"
  protocol: "grpc"

logging:
  level: "error"
  format: "json"

tls:
  enabled: true
  client_auth: "verify"
  server_cn: "localhost"

auth:
  enabled: true
  type: "mtls"

datastore:
  engine: "pebble"
  mode: "standalone"
  path: "` + filepath.Join(dir, "storage") + `"

default_backend: "software"

backends:
  software:
    enabled: true
    path: "` + filepath.Join(dir, "software") + `"

barrier:
  enabled: true
  strategy: "none"

ca:
  identity:
    - subject:
        cn: "xkmsd run lifecycle test CA"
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
`
	path := filepath.Join(dir, "xkmsd.yaml")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

func TestRun_FullLifecycleGracefulShutdown(t *testing.T) {
	runUntilReadyThenStop(t, writeRunLifecycleConfig(t))
}

// TestRun_AfterInitLogsNoFalseCredentialWarning runs `xkmsd init` and then the
// daemon on the same configuration. Init's ceremony CA issues the admin
// certificate, not the daemon's own CA, so the start must not report it as a
// certificate that fails to verify.
func TestRun_AfterInitLogsNoFalseCredentialWarning(t *testing.T) {
	path := writeRunLifecycleConfig(t)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	content = bytes.Replace(content, []byte(`level: "error"`), []byte(`level: "debug"`), 1)
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	storage := filepath.Join(filepath.Dir(path), "storage")

	// A file, not a pipe: the daemon logs more than a pipe buffers.
	logPath := filepath.Join(t.TempDir(), "xkmsd.log")
	logFile, err := os.Create(logPath)
	if err != nil {
		t.Fatalf("create log: %v", err)
	}
	origStdout, origStderr := os.Stdout, os.Stderr
	restore := func() { os.Stdout, os.Stderr = origStdout, origStderr }
	t.Cleanup(func() {
		restore()
		_ = logFile.Close()
	})
	os.Stdout, os.Stderr = logFile, logFile

	if code := runInit([]string{"--config", path, "--so-pin", "test-so-pin", "--data-dir", storage}); code != 0 {
		t.Fatalf("runInit() = %d, want 0", code)
	}
	issued, err := os.ReadFile(filepath.Join(storage, "admin-cert.pem"))
	if err != nil {
		t.Fatalf("init wrote no admin certificate: %v", err)
	}
	runUntilReadyThenStop(t, path)
	restore()

	logged, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	// The debug line proves the start reached the credential check and that
	// its log was captured; without it the absence below would prove nothing.
	if !bytes.Contains(logged, []byte("admin credential: issued by the init ceremony root")) {
		t.Error("the start did not log that the init ceremony root issued the admin credential")
	}
	if bytes.Contains(logged, []byte("does not verify against the CA bundle")) {
		t.Error("a start after xkmsd init logged the false admin-certificate warning")
	}
	after, err := os.ReadFile(filepath.Join(storage, "admin-cert.pem"))
	if err != nil {
		t.Fatalf("read admin certificate after the start: %v", err)
	}
	if !bytes.Equal(issued, after) {
		t.Error("the start changed the admin certificate init issued")
	}
}

// runUntilReadyThenStop drives run() with the configuration at path until it
// serves, stops it with SIGTERM and checks it ended cleanly.
func runUntilReadyThenStop(t *testing.T, path string) {
	t.Helper()
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	origArgs := os.Args
	os.Args = []string{"xkmsd", "--config", path}
	t.Cleanup(func() { os.Args = origArgs })

	// adminRouterState is package-level; clear any value an earlier test left so
	// the readiness wait below observes THIS run() reaching it.
	adminRouterState.Store(nil)

	done := make(chan int, 1)
	go func() { done <- run() }()

	// Wait until run() has reached its shutdown wait before delivering the
	// signal. run() registers its signal handler (setupSignalHandler) before
	// serve(), and serve() publishes adminRouterState in finalizeAdminModule
	// immediately before blocking on the shutdown context, so a non-nil
	// adminRouterState proves the handler is installed. A fixed sleep raced
	// the handler registration on a loaded CI runner: the SIGTERM landed first
	// and run() then waited forever.
	deadline := time.Now().Add(30 * time.Second)
	for adminRouterState.Load() == nil {
		select {
		case code := <-done:
			t.Fatalf("run() returned %d before reaching its shutdown wait", code)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("run() did not reach its shutdown wait within 30s")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("failed to send SIGTERM to self: %v", err)
	}

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run() = %d, want 0 for a graceful shutdown", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run() did not return after SIGTERM was delivered")
	}

	if h := adminRouterState.Load(); h == nil {
		t.Fatal("run() returned before finalizeAdminModule published adminRouterState")
	}

	// The config-reload goroutine reads the flag set at reload time, so one
	// that outlives run() races every later test that swaps flag.CommandLine.
	if n := liveReloaders.Load(); n != 0 {
		t.Fatalf("%d config-reload goroutine(s) still running after run() returned, want 0", n)
	}
}

// TestStartConfigReloader_ReloadsOnEachSignal pins that every signal on the
// reload channel runs one reload while the reloader is live.
func TestStartConfigReloader_ReloadsOnEachSignal(t *testing.T) {
	reloadCh := make(chan os.Signal)
	reloaded := make(chan struct{})
	stop := startConfigReloader(reloadCh, func() { reloaded <- struct{}{} })
	defer stop()

	for i := 0; i < 2; i++ {
		reloadCh <- syscall.SIGHUP
		select {
		case <-reloaded:
		case <-time.After(5 * time.Second):
			t.Fatalf("signal %d did not trigger a reload", i+1)
		}
	}
}

// TestStartConfigReloader_StopWaitsForExit pins that stop returns only after
// the goroutine has exited, so nothing reloads once stop has returned.
func TestStartConfigReloader_StopWaitsForExit(t *testing.T) {
	before := liveReloaders.Load()
	reloadCh := make(chan os.Signal, 1)
	stop := startConfigReloader(reloadCh, func() {
		t.Error("reload ran after stop returned")
	})
	if got := liveReloaders.Load(); got != before+1 {
		t.Fatalf("liveReloaders = %d while running, want %d", got, before+1)
	}

	stop()
	if got := liveReloaders.Load(); got != before {
		t.Fatalf("liveReloaders = %d after stop, want %d", got, before)
	}
	// A signal that arrives after stop has nobody to deliver it to.
	reloadCh <- syscall.SIGHUP
}
