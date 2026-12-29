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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runStandIn runs a stand-in with the given body under a limit of limit and
// returns the combined output and the error of the runner.
func runStandIn(t *testing.T, body string, limit time.Duration) (string, error) {
	t.Helper()
	r := &TestRunner{CLIBinPath: standInCLI(t, body), Timeout: limit}
	stdout, stderr, err := r.RunCommand(t, "frost", "--help")
	return stdout + stderr, err
}

func TestRefusal_AcceptsAFailureExitCode(t *testing.T) {
	_, err := runStandIn(t, "exit 7", 0)
	if got := Refusal(err); got != nil {
		t.Errorf("exit code 7: %v, want a refusal", got)
	}
}

func TestRefusal_RejectsSuccess(t *testing.T) {
	_, err := runStandIn(t, "exit 0", 0)
	if Refusal(err) == nil {
		t.Error("a command that succeeded counts as a refusal")
	}
}

// noAnswerCases are the ways a command ends without an answer of its own.
// Each stand-in prints text that would name a reason if it had exited.
func noAnswerCases(t *testing.T, printed string) map[string]func() (string, error) {
	t.Helper()
	echo := "echo '" + printed + "'\n"
	return map[string]func() (string, error){
		"deadline": func() (string, error) {
			out, err := runStandIn(t, echo+"exec sleep "+standInSleep, time.Second)
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("error %v, want context.DeadlineExceeded", err)
			}
			return out, err
		},
		"held output": func() (string, error) {
			out, err := runStandIn(t, echo+"sleep "+standInSleep+" &\nexit 0", 0)
			if !errors.Is(err, exec.ErrWaitDelay) {
				t.Fatalf("error %v, want exec.ErrWaitDelay", err)
			}
			return out, err
		},
		"held output after a failure code": func() (string, error) {
			out, err := runStandIn(t, echo+"sleep "+standInSleep+" &\nexit 7", 0)
			if !errors.Is(err, exec.ErrWaitDelay) || !strings.Contains(err.Error(), "exit status 7") {
				t.Fatalf("error %v, want exec.ErrWaitDelay and the exit status", err)
			}
			return out, err
		},
		"signal": func() (string, error) {
			out, err := runStandIn(t, echo+"kill -9 $$", 0)
			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != -1 {
				t.Fatalf("error %v (%T), want *exec.ExitError of a signal", err, err)
			}
			return out, err
		},
		"no binary": func() (string, error) {
			r := &TestRunner{CLIBinPath: filepath.Join(t.TempDir(), "absent")}
			_, _, err := r.RunCommand(t, "frost", "--help")
			return printed, err
		},
	}
}

func TestRefusal_RejectsACommandWithoutAnswer(t *testing.T) {
	for name, run := range noAnswerCases(t, "refused") {
		t.Run(name, func(t *testing.T) {
			_, err := run()
			got := Refusal(err)
			if got == nil {
				t.Fatalf("%v counts as a refusal", err)
			}
			if !errors.Is(got, err) || !strings.Contains(got.Error(), err.Error()) {
				t.Errorf("error %v does not carry the command's error %v", got, err)
			}
		})
	}
}

func TestSubcommandCompiled_Answers(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"help", "echo usage", true},
		{"help says not compiled", "echo 'frost: not compiled'", false},
		{"unknown command", `echo 'Error: unknown command "frost" for "xkmsctl"' >&2; exit 1`, false},
		{"refusal says not compiled", "echo 'frost: not compiled' >&2; exit 1", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, runErr := runStandIn(t, tc.body, 0)
			got, err := SubcommandCompiled("frost", out, runErr)
			if err != nil || got != tc.want {
				t.Errorf("compiled %v, error %v; want %v", got, err, tc.want)
			}
		})
	}
}

// TestSubcommandCompiled_OtherFailureIsAnError: a probe that failed without
// saying that the command asked for is absent drops no family.
func TestSubcommandCompiled_OtherFailureIsAnError(t *testing.T) {
	for name, body := range map[string]string{
		"no text":               "exit 1",
		"another error":         "echo 'Error: unknown' >&2; exit 1",
		"another command":       `echo 'Error: unknown command "fido2" for "xkmsctl"' >&2; exit 1`,
		"longer command's name": `echo 'Error: unknown command "frosty" for "xkmsctl"' >&2; exit 1`,
	} {
		t.Run(name, func(t *testing.T) {
			out, runErr := runStandIn(t, body, 0)
			compiled, err := SubcommandCompiled("frost", out, runErr)
			if compiled || !errors.Is(err, runErr) || !strings.Contains(err.Error(), strings.TrimSpace(out)) {
				t.Errorf("compiled %v, error %v; want the error %v with the output %q", compiled, err, runErr, out)
			}
		})
	}
}

// TestSubcommandCompiled_NoAnswerIsAnError: a probe that did not run to its
// end drops no family, whatever it printed before.
func TestSubcommandCompiled_NoAnswerIsAnError(t *testing.T) {
	for name, run := range noAnswerCases(t, "frost: not compiled") {
		t.Run(name, func(t *testing.T) {
			out, runErr := run()
			compiled, err := SubcommandCompiled("frost", out, runErr)
			if compiled || !errors.Is(err, runErr) {
				t.Errorf("compiled %v, error %v; want the error %v", compiled, err, runErr)
			}
		})
	}
}

// TestUnsupportedOnBackend_NoAnswerIsNoSkip: a skip marker printed by a
// command that did not run to its end does not skip the cell; the same marker
// from one that exited with a failure code does.
func TestUnsupportedOnBackend_NoAnswerIsNoSkip(t *testing.T) {
	const marker = "marker of a missing capability"
	def := CommandDefinition{Name: "stand-in", SkipWhenOutputContains: []string{marker}, SkipWhenReason: "missing capability"}

	out, err := runStandIn(t, "echo '"+marker+"'; exit 1", 0)
	refused := &TestResult{Stdout: out, Error: err}
	if _, skip := unsupportedOnBackend(def, refused); !skip || refused.NoAnswer() {
		t.Errorf("exit code 1 with the marker: skip=%v, NoAnswer=%v; want a skip", skip, refused.NoAnswer())
	}
	for name, run := range noAnswerCases(t, marker) {
		t.Run(name, func(t *testing.T) {
			out, err := run()
			result := &TestResult{Stdout: out, Error: err}
			if reason, skip := unsupportedOnBackend(def, result); skip || !result.NoAnswer() {
				t.Errorf("%v: skip=%v (%s), NoAnswer=%v; want no skip", err, skip, reason, result.NoAnswer())
			}
		})
	}
}
