//go:build integration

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

package integration

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/test/integration/api/commands"
)

// How the command that prints the marker ends: with a failure code, which
// makes the marker its answer, or at the deadline of its runner.
const (
	endsWithFailure = "exit 1"
	runsOutOfTime   = "exec sleep 60"
)

// outcome is a testing.TB that records how the code under test ended instead
// of ending the test that watches it.
type outcome struct {
	testing.TB
	failed, skipped string
}

func (o *outcome) Fatalf(format string, args ...any) {
	o.failed = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

func (o *outcome) Skip(args ...any) {
	o.skipped = fmt.Sprint(args...)
	runtime.Goexit()
}

func (o *outcome) Skipf(format string, args ...any) { o.Skip(fmt.Sprintf(format, args...)) }

// watch runs f to its end, its failure or its skip.
func watch(t *testing.T, f func(testing.TB)) *outcome {
	t.Helper()
	o := &outcome{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(o)
	}()
	<-done
	return o
}

// requireTimedOut fails unless the code under test failed with the marker the
// command printed and with the error of its deadline.
func (o *outcome) requireTimedOut(t *testing.T, marker string) {
	t.Helper()
	if o.skipped != "" {
		t.Errorf("skipped: %s", o.skipped)
	}
	if !strings.Contains(o.failed, marker) || !strings.Contains(o.failed, "did not finish within its limit") {
		t.Errorf("failure %q, want one with %q and the deadline", o.failed, marker)
	}
}

// markerWorkflow returns a workflow whose CLI is a stand-in: verb prints
// marker and ends as ending says, every other command succeeds. calls returns
// the command lines the stand-in was started with.
func markerWorkflow(t *testing.T, protocol commands.ProtocolType, verb, marker, ending string) (w *secretsWorkflow, calls func() string) {
	t.Helper()
	w, calls = standInWorkflow(t, protocol, fmt.Sprintf(`*"%s"*) echo '%s' >&2; %s ;;
*"vault enroll"*) echo '{"recovery_code":"stand-in"}' ;;`, verb, marker, ending))
	if ending == runsOutOfTime {
		w.runner.Timeout = 2 * time.Second
	}
	return w, calls
}

// standInWorkflow returns a workflow whose CLI is a stand-in that answers a
// command line by cases, the branches of a sh case; one that matches none
// succeeds. calls returns the command lines the stand-in was started with.
func standInWorkflow(t *testing.T, protocol commands.ProtocolType, cases string) (w *secretsWorkflow, calls func() string) {
	t.Helper()
	dir := t.TempDir()
	log, bin := filepath.Join(dir, "calls"), filepath.Join(dir, "xkmsctl")
	body := fmt.Sprintf(`#!/bin/sh
echo "$*" >> '%s'
case "$*" in
%s
esac
`, log, cases)
	if err := os.WriteFile(bin, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	runner := &commands.TestRunner{CLIBinPath: bin, RESTBaseURL: "stand-in"}
	return &secretsWorkflow{runner: runner, protocol: protocol, state: &secretsState{}}, func() string {
		t.Helper()
		lines, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		return string(lines)
	}
}

// TestSecretsSkipKnown_TimeoutIsNoSkip: each marker of an environment limit
// skips the cell of a command that failed with it, not of one that printed it
// and ran out of time.
func TestSecretsSkipKnown_TimeoutIsNoSkip(t *testing.T) {
	for _, tc := range []struct {
		name, verb, marker string
		protocol           commands.ProtocolType
	}{
		{"password-status", "password status", "vault is locked", commands.ProtocolEmbedded},
		{"piv-list", "piv list", "PIV manager not initialized", commands.ProtocolREST},
		{"piv-list", "piv list", "needs a smart card", commands.ProtocolREST},
	} {
		t.Run(tc.marker, func(t *testing.T) {
			run := func(ending string) (*commands.TestResult, *outcome) {
				w, _ := markerWorkflow(t, tc.protocol, tc.verb, tc.marker, ending)
				cmd := w.command(t, tc.name)
				result := w.exec(t, cmd, nil)
				if !strings.Contains(result.Stderr, tc.marker) {
					t.Fatalf("stderr %q lacks the marker: %s", result.Stderr, result.Message)
				}
				return result, watch(t, func(tb testing.TB) { w.skipKnown(tb, cmd, result) })
			}
			if _, got := run(endsWithFailure); got.skipped == "" {
				t.Error("a failure with the marker is not skipped")
			}
			result, got := run(runsOutOfTime)
			if got.skipped != "" || !result.NoAnswer() {
				t.Errorf("skipped %q after %q, want no skip", got.skipped, result.Message)
			}
		})
	}
}

// TestSecretsVaultSetup_TimeoutDoesNotEnroll: an unlock that says the vault
// has no factor leads to the first enrollment, one that says so and runs out
// of time fails.
func TestSecretsVaultSetup_TimeoutDoesNotEnroll(t *testing.T) {
	const marker = "personal vault has no enrolled factor"

	w, calls := markerWorkflow(t, commands.ProtocolREST, "password unlock", marker, endsWithFailure)
	if got := watch(t, w.vaultSetup); got.failed != "" || !strings.Contains(calls(), "password vault enroll") {
		t.Errorf("exit code 1: failure %q, commands\n%s\nwant an enrollment", got.failed, calls())
	}

	w, calls = markerWorkflow(t, commands.ProtocolREST, "password unlock", marker, runsOutOfTime)
	watch(t, w.vaultSetup).requireTimedOut(t, marker)
	if strings.Contains(calls(), "password vault enroll") {
		t.Errorf("enrolled after the unlock ran out of time:\n%s", calls())
	}
}

// TestSecretsPINSet_TimeoutDoesNotRecover: a set refused because the PIN is
// already set leads to the verify, one that says so and runs out of time
// fails with neither a verify nor a restore.
func TestSecretsPINSet_TimeoutDoesNotRecover(t *testing.T) {
	const marker = "PIN already set"

	for _, ending := range []string{endsWithFailure, runsOutOfTime} {
		w, calls := markerWorkflow(t, commands.ProtocolREST, "pin so-set", marker, ending)
		ok, restored := false, false
		got := watch(t, func(tb testing.TB) {
			ok = w.pinSetCell(tb, "pin-so-set", "pin-so-verify", func(testing.TB) bool {
				restored = true
				return true
			})
		})
		verified := strings.Contains(calls(), "pin so-verify")
		if ending == endsWithFailure {
			if !ok || !verified {
				t.Errorf("exit code 1: passed=%v, verified=%v, failure %q; want the PIN verified", ok, verified, got.failed)
			}
			continue
		}
		got.requireTimedOut(t, marker)
		if ok || verified || restored {
			t.Errorf("deadline: passed=%v, verified=%v, restored=%v; want none", ok, verified, restored)
		}
	}
}

// TestSecretsPINSet_VerifyTimeoutFails: after a set refused because the PIN is
// already set, a verify that is refused leads to the restore and a second
// verify. A verify that runs out of time fails the cell with its deadline: the
// first one before any restore, though a second would pass, and the second one
// as what it is, not as a PIN of unknown value.
func TestSecretsPINSet_VerifyTimeoutFails(t *testing.T) {
	const marker = "PIN does not match"

	for _, tc := range []struct {
		name, first, second string // how the verify before and after the restore ends
		verifies            int
		restored, timedOut  bool
	}{
		{"refused, then passes", endsWithFailure, "exit 0", 2, true, false},
		{"first runs out of time", runsOutOfTime, "exit 0", 1, false, true},
		{"second runs out of time", endsWithFailure, runsOutOfTime, 2, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := filepath.Join(t.TempDir(), "restored")
			w, calls := standInWorkflow(t, commands.ProtocolREST, fmt.Sprintf(`*"pin so-set"*) echo 'PIN already set' >&2; exit 1 ;;
*"pin so-verify"*) echo '%s' >&2; if [ -e '%s' ]; then %s; else %s; fi ;;`, marker, state, tc.second, tc.first))
			w.runner.Timeout = 2 * time.Second
			ok, restored := false, false
			got := watch(t, func(tb testing.TB) {
				ok = w.pinSetCell(tb, "pin-so-set", "pin-so-verify", func(tb testing.TB) bool {
					restored = true
					if err := os.WriteFile(state, nil, 0o600); err != nil {
						tb.Fatalf("restore: %v", err)
					}
					return true
				})
			})
			if tc.timedOut {
				got.requireTimedOut(t, marker)
			}
			verifies := strings.Count(calls(), "pin so-verify")
			if ok == tc.timedOut || restored != tc.restored || verifies != tc.verifies {
				t.Errorf("passed=%v, restored=%v, %d verifies, failure %q; want passed=%v, restored=%v, %d verifies",
					ok, restored, verifies, got.failed, !tc.timedOut, tc.restored, tc.verifies)
			}
		})
	}
}
