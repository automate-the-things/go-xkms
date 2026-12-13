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

//go:build integration && initceremony

package initceremony

import (
	"os/exec"
	"strings"
	"testing"
	"time"
)

// TestWaitReady_ProcessExitFailsFast checks that a readiness wait gives up
// as soon as the watched process exits, reporting its exit status and its
// last output, instead of polling until the whole budget is spent.
func TestWaitReady_ProcessExitFailsFast(t *testing.T) {
	cmd := exec.Command("sh", "-c", "echo first words; echo last words >&2; exit 3")
	proc, err := startWatched(cmd, nil)
	if err != nil {
		t.Fatalf("start helper process: %v", err)
	}

	const budget = 2 * time.Minute
	start := time.Now()
	err = waitReady(budget, proc, func() bool { return false })
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("waitReady returned nil for a process that exited before it was ready")
	}
	if elapsed > 10*time.Second {
		t.Fatalf("waitReady took %s to notice the exit; want well under the %s budget", elapsed, budget)
	}
	for _, want := range []string{"exit status 3", "first words", "last words"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("waitReady error %q does not carry %q", err, want)
		}
	}
}
