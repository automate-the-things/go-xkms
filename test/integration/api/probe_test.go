// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build integration

package integration

import (
	"net"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// setProbeWindow shortens serverProbeWindow for one test.
func setProbeWindow(t *testing.T, window time.Duration) {
	t.Helper()
	saved := serverProbeWindow
	serverProbeWindow = window
	t.Cleanup(func() { serverProbeWindow = saved })
}

// freeTCPAddr returns a loopback address no listener holds.
func freeTCPAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve a loopback port: %v", err)
	}
	addr := ln.Addr().String()
	if err := ln.Close(); err != nil {
		t.Fatalf("release loopback port %s: %v", addr, err)
	}
	return addr
}

// TestServerProbeWaitsForLateListener: a server that starts answering after
// the first try is reported up, not down (#3220: one 2-second try failed the
// suite while the server was busy).
func TestServerProbeWaitsForLateListener(t *testing.T) {
	setProbeWindow(t, 15*time.Second)
	addr := freeTCPAddr(t)

	started := make(chan net.Listener, 1)
	go func() {
		time.Sleep(1500 * time.Millisecond)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			started <- nil
			return
		}
		started <- ln
	}()
	t.Cleanup(func() {
		if ln := <-started; ln != nil {
			_ = ln.Close()
		}
	})

	if !isGRPCServerAvailable(t, &TestConfig{GRPCAddr: addr}) {
		t.Fatalf("probe reported %s down although it listens after 1.5s", addr)
	}
}

// TestServerProbeReportsGoneServer: a server that never answers is reported
// down after the window, a later probe of it fails at once, and a probe that
// finds it back clears that.
func TestServerProbeReportsGoneServer(t *testing.T) {
	const window = 2 * time.Second
	setProbeWindow(t, window)
	cfg := &TestConfig{MCPAddr: freeTCPAddr(t)}

	start := time.Now()
	if isMCPServerAvailable(t, cfg) {
		t.Fatalf("probe reported %s up with no listener", cfg.MCPAddr)
	}
	if took := time.Since(start); took < window {
		t.Fatalf("probe gave up after %s, before its %s window", took, window)
	}

	start = time.Now()
	if isMCPServerAvailable(t, cfg) {
		t.Fatalf("second probe reported %s up with no listener", cfg.MCPAddr)
	}
	if took := time.Since(start); took >= window {
		t.Fatalf("second probe of a server already found down waited %s", took)
	}

	ln, err := net.Listen("tcp", cfg.MCPAddr)
	if err != nil {
		t.Fatalf("listen on %s: %v", cfg.MCPAddr, err)
	}
	defer ln.Close()
	if !isMCPServerAvailable(t, cfg) {
		t.Fatalf("probe reported %s down with a listener", cfg.MCPAddr)
	}
	if _, down := serverProbesDown.Load("MCP " + cfg.MCPAddr); down {
		t.Fatal("a probe that found the server kept it recorded as down")
	}
}

// TestProbeServerRetriesFailedTries: probeServer tries again after a failed
// try and reports the server up on the first try that succeeds.
func TestProbeServerRetriesFailedTries(t *testing.T) {
	setProbeWindow(t, 10*time.Second)

	tries := 0
	up := probeServer(t, "fake "+t.Name(), func() error {
		tries++
		if tries < 3 {
			return &errs.Message{Msg: "not yet"}
		}
		return nil
	})
	if !up {
		t.Fatal("probe reported down although its third try succeeded")
	}
	if tries != 3 {
		t.Fatalf("probe made %d tries, want 3", tries)
	}
}
