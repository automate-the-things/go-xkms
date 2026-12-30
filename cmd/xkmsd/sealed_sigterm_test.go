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

// The tests here drive run() on a passphrase-barrier node and signal it. As
// in TestRun_FullLifecycleGracefulShutdown, the signal goes to this test
// process; run()'s handler is an ordinary signal.Notify, so the signal only
// cancels this run()'s shutdown context once the handler is installed. None
// of them is parallel, so two signals never overlap.

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/server"
)

// startSealedRun starts run() on a passphrase-barrier node that nobody
// unseals and returns once run() waits in server construction behind the
// sealed-window listener, with its PID file written. It returns run()'s
// result channel and the PID file path.
func startSealedRun(t *testing.T) (chan int, string) {
	t.Helper()
	cfgPath, _, port := writeWALDaemonConfig(t)
	pidFile := filepath.Join(t.TempDir(), "xkmsd.pid")
	setRunArgs(t, "--config", cfgPath, "--pid-file", pidFile)

	done := make(chan int, 1)
	go func() { done <- run() }()

	// The sealed-window listener accepting on the REST port proves run() is
	// inside server construction, waiting for an unseal.
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(60 * time.Second)
	for {
		select {
		case code := <-done:
			t.Fatalf("run() returned %d before reaching the sealed wait", code)
		default:
		}
		conn, err := net.DialTimeout("tcp", addr, 200*time.Millisecond)
		if err == nil {
			_ = conn.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sealed-window listener did not come up within 60s")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(pidFile); err != nil {
		t.Fatalf("PID file not written before the sealed wait: %v", err)
	}
	return done, pidFile
}

// signalAndAwaitExit sends sig to this process, waits for run() to return
// and checks its deferred PID-file removal ran. It returns run()'s code.
func signalAndAwaitExit(t *testing.T, sig syscall.Signal, done <-chan int, pidFile string) int {
	t.Helper()
	if err := syscall.Kill(syscall.Getpid(), sig); err != nil {
		t.Fatalf("failed to send %v to self: %v", sig, err)
	}
	var code int
	select {
	case code = <-done:
	case <-time.After(15 * time.Second):
		t.Fatalf("run() did not return after %v", sig)
	}
	if _, err := os.Stat(pidFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PID file still present after run() returned (stat err %v)", err)
	}
	return code
}

// TestRun_SIGTERMWhileSealedExitsZero: a SIGTERM delivered during the sealed
// wait must end it: run() returns 0 and its deferred PID-file removal runs.
func TestRun_SIGTERMWhileSealedExitsZero(t *testing.T) {
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	done, pidFile := startSealedRun(t)
	if code := signalAndAwaitExit(t, syscall.SIGTERM, done, pidFile); code != 0 {
		t.Fatalf("run() = %d, want 0 for SIGTERM while sealed", code)
	}
}

// TestRun_SIGINTWhileSealedExitsZero: SIGINT (an interactive Ctrl-C) during
// the sealed wait ends it the same way SIGTERM does.
func TestRun_SIGINTWhileSealedExitsZero(t *testing.T) {
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	done, pidFile := startSealedRun(t)
	if code := signalAndAwaitExit(t, syscall.SIGINT, done, pidFile); code != 0 {
		t.Fatalf("run() = %d, want 0 for SIGINT while sealed", code)
	}
}

// TestRun_SignalWhileSealedWithReleaseFailureExitsNonZero: a signal ends the
// sealed wait, but releasing what construction built fails (a storage close
// or flush error, joined into the error New returns). That is not a clean
// shutdown, so run() must not report success.
func TestRun_SignalWhileSealedWithReleaseFailureExitsNonZero(t *testing.T) {
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	injected := errors.New("server: close storage after a cancelled boot: injected flush failure")
	orig := newServer
	newServer = func(cfg *config.Config, opts ...server.Option) (*server.Server, error) {
		srv, err := orig(cfg, opts...)
		if err != nil {
			err = errors.Join(err, injected)
		}
		return srv, err
	}
	t.Cleanup(func() { newServer = orig })

	done, pidFile := startSealedRun(t)
	if code := signalAndAwaitExit(t, syscall.SIGTERM, done, pidFile); code == 0 {
		t.Fatal("run() = 0 after a signal while sealed whose release failed, want non-zero")
	}
}

// TestRun_SignalAfterUnsealExitsZero: once the operator unseals, the boot
// context has done its job. The server must come up and stay up (the boot
// context ending construction early would make run() return before any
// signal), and a later SIGTERM is an ordinary graceful shutdown: run()
// returns 0 and its PID file is gone.
func TestRun_SignalAfterUnsealExitsZero(t *testing.T) {
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	cfgPath, storage, port := writeWALDaemonConfig(t)
	walDaemonProvision(t, cfgPath)
	pidFile := filepath.Join(t.TempDir(), "xkmsd.pid")
	setRunArgs(t, "--config", cfgPath, "--pid-file", pidFile)

	// adminRouterState is package-level; clear any value an earlier test left
	// so the serving wait below observes THIS run() reaching it.
	adminRouterState.Store(nil)

	done := make(chan int, 1)
	go func() { done <- run() }()
	t.Cleanup(func() { walDaemonStop(t, done) })

	walDaemonUnseal(t, storage, fmt.Sprintf("https://127.0.0.1:%d", port), done)

	// serve() publishes adminRouterState immediately before it blocks on the
	// shutdown context, so a non-nil value proves the server is serving.
	deadline := time.Now().Add(60 * time.Second)
	for adminRouterState.Load() == nil {
		select {
		case code := <-done:
			done <- code
			t.Fatalf("run() returned %d after the unseal, before serving", code)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("run() did not start serving within 60s of the unseal")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// No signal yet: the running server must not end on its own.
	select {
	case code := <-done:
		done <- code
		t.Fatalf("run() returned %d while serving, before any signal", code)
	case <-time.After(time.Second):
	}

	code := signalAndAwaitExit(t, syscall.SIGTERM, done, pidFile)
	done <- code // let the cleanup see run() has already returned
	if code != 0 {
		t.Fatalf("run() = %d, want 0 for SIGTERM after the unseal", code)
	}
	if n := liveReloaders.Load(); n != 0 {
		t.Fatalf("%d config-reload goroutine(s) still running after run() returned, want 0", n)
	}
}
