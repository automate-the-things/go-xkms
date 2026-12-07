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

// TestRun_SIGTERMWhileSealedExitsZero drives run() on a passphrase-barrier
// node that nobody unseals, so run() blocks in server construction behind
// the sealed-window listener. A SIGTERM delivered there must end the wait:
// run() returns 0 and its deferred PID-file removal runs. As in
// TestRun_FullLifecycleGracefulShutdown, the signal goes to this test
// process; run()'s handler is an ordinary signal.Notify, so the signal only
// cancels this run()'s shutdown context once the handler is installed.

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"
)

func TestRun_SIGTERMWhileSealedExitsZero(t *testing.T) {
	restoreFlags := swapFlagCommandLine(t)
	defer restoreFlags()

	cfgPath, _, port := writeWALDaemonConfig(t)
	pidFile := filepath.Join(t.TempDir(), "xkmsd.pid")

	origArgs := os.Args
	os.Args = []string{"xkmsd", "--config", cfgPath, "--pid-file", pidFile}
	t.Cleanup(func() { os.Args = origArgs })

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

	if err := syscall.Kill(syscall.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatalf("failed to send SIGTERM to self: %v", err)
	}

	select {
	case code := <-done:
		if code != 0 {
			t.Fatalf("run() = %d, want 0 for SIGTERM while sealed", code)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run() did not return after SIGTERM while sealed")
	}

	if _, err := os.Stat(pidFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("PID file still present after run() returned (stat err %v)", err)
	}
}
