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

package commands

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// standInSleep is how long a hanging stand-in sleeps: far past every limit
// here, short enough that nothing it leaves behind outlives the run by much.
const standInSleep = "60"

// standInCLI writes a CLI stand-in that runs body in sh.
func standInCLI(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "xkmsctl")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

// requireEndedAtLimit fails unless err names the command and the limit and
// the call returned well before the stand-in's own end.
func requireEndedAtLimit(t *testing.T, err error, start time.Time, names ...string) {
	t.Helper()
	if took := time.Since(start); took > 40*time.Second {
		t.Fatalf("returned after %s: the stand-in was not ended at its limit", took)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want context.DeadlineExceeded", err)
	}
	for _, name := range names {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error lacks %q: %v", name, err)
		}
	}
}

func TestRunCommand_EndsAHangingCommand(t *testing.T) {
	r := (&TestRunner{CLIBinPath: standInCLI(t, "echo started; exec sleep "+standInSleep)}).WithTimeout(time.Second)
	start := time.Now()
	stdout, _, err := r.RunCommand(t, "key", "generate", "k1")
	requireEndedAtLimit(t, err, start, "xkmsctl key generate k1", "1s")
	if stdout != "started\n" {
		t.Errorf("stdout %q, want what the command printed before it was ended", stdout)
	}
}

// TestRunCommand_EndsAHangingCommandWhoseChildHoldsStdout: ending the
// command leaves its child alive with the stdout pipe open.
func TestRunCommand_EndsAHangingCommandWhoseChildHoldsStdout(t *testing.T) {
	r := &TestRunner{CLIBinPath: standInCLI(t, "sleep "+standInSleep+" &\nwait"), Timeout: time.Second}
	start := time.Now()
	_, _, err := r.RunCommand(t, "key", "list")
	requireEndedAtLimit(t, err, start, "xkmsctl key list", "1s")
}

// TestRunCommand_ReturnsWhenAnExitedCommandLeavesStdoutOpen: the command
// itself exits 0, the child it left holds the pipe.
func TestRunCommand_ReturnsWhenAnExitedCommandLeavesStdoutOpen(t *testing.T) {
	r := &TestRunner{CLIBinPath: standInCLI(t, "sleep "+standInSleep+" &\nexit 0")}
	start := time.Now()
	_, _, err := r.RunCommand(t, "key", "list")
	if took := time.Since(start); took > 40*time.Second {
		t.Fatalf("returned after %s: the open pipe held the call", took)
	}
	if !errors.Is(err, exec.ErrWaitDelay) || !strings.Contains(err.Error(), "xkmsctl key list") {
		t.Errorf("error %v, want exec.ErrWaitDelay with the command's name", err)
	}
}

// TestRunCommand_TimeoutErrorMasksCredentials passes every flag whose value
// is a secret in both forms. The flags are written out here, so one taken
// from secretFlags fails the test, as does one added there only.
func TestRunCommand_TimeoutErrorMasksCredentials(t *testing.T) {
	flags := []string{
		"--token", "--password", "--pin", "--so-pin", "--secret",
		"--new-pin", "--current-pin", "--passphrase", "--recovery-code",
		"--credential-hex", "--access-token", "--value",
		"--refresh-token", "--id-token", "--client-secret",
		"--pkcs11-pin", "--user-pin", "--key-hex", "--owner-auth",
	}
	if !slices.Equal(flags, secretFlags) {
		t.Errorf("secretFlags %v, want the flags this test passes %v", secretFlags, flags)
	}

	args := []string{"pin", "set"}
	names := []string{"pin set"}
	sentinels := map[string]string{}
	for i, flag := range flags {
		spaced, joined := fmt.Sprintf("SENTINEL-SPACED-%d-", i), fmt.Sprintf("SENTINEL-JOINED-%d-", i)
		args = append(args, flag, spaced, flag+"="+joined)
		names = append(names, flag+" [REDACTED]", flag+"=[REDACTED]")
		sentinels[spaced], sentinels[joined] = flag+" value", flag+"=value"
	}

	r := &TestRunner{CLIBinPath: standInCLI(t, "exec sleep "+standInSleep), Timeout: time.Second}
	start := time.Now()
	_, _, err := r.RunCommand(t, args...)
	requireEndedAtLimit(t, err, start, names...)
	for sentinel, form := range sentinels {
		if strings.Contains(err.Error(), sentinel) {
			t.Errorf("error carries the credential of %q: %v", form, err)
		}
	}
}

func TestRunCommand_FailureKeepsItsExitCode(t *testing.T) {
	r := NewTestRunner()
	r.CLIBinPath = standInCLI(t, "echo refused >&2; exit 7")
	_, stderr, err := r.RunCommand(t, "key", "get")
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 7 {
		t.Errorf("error %v (%T), want *exec.ExitError with exit code 7", err, err)
	}
	if stderr != "refused\n" {
		t.Errorf("stderr %q", stderr)
	}
}

// TestCommandTimeout_Default: neither a new runner nor a zero one runs a
// command without a deadline.
func TestCommandTimeout_Default(t *testing.T) {
	if got := NewTestRunner().Timeout; got != 2*time.Minute {
		t.Errorf("default timeout %s, want 2m", got)
	}
	r := &TestRunner{CLIBinPath: standInCLI(t, "echo ok")}
	if stdout, _, err := r.RunCommand(t, "version"); err != nil || stdout != "ok\n" {
		t.Errorf("zero timeout: stdout %q, error %v; want the command to run", stdout, err)
	}
}

func TestIsCLIAvailable_EndsAHangingBinary(t *testing.T) {
	r := &TestRunner{CLIBinPath: standInCLI(t, "exec sleep "+standInSleep), Timeout: time.Second}
	start := time.Now()
	if r.IsCLIAvailable(t) {
		t.Error("a binary whose version command hangs is reported available")
	}
	if took := time.Since(start); took > 40*time.Second {
		t.Fatalf("returned after %s: the version check has no deadline", took)
	}
}
