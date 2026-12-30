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
	"errors"
	"fmt"
	"os/exec"
	"strings"
)

// Refusal returns nil when err, the error of a CLI command, says that the
// command ran to its end and failed: an *exec.ExitError with a positive exit
// code. For everything else it returns an error that says what happened
// instead: the command succeeded, was ended at its deadline or by a signal,
// left its output open, or never started.
func Refusal(err error) error {
	if err == nil {
		return errors.New("the command succeeded")
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() > 0 {
		return nil
	}
	return fmt.Errorf("the command did not exit with a failure code: %w", err)
}

// NoAnswer reports whether the command of res ended without an answer of its
// own (see Refusal). What it printed until then says nothing about why it
// failed.
func (res *TestResult) NoAnswer() bool {
	return res.Error != nil && Refusal(res.Error) != nil
}

// stubDiagnostics holds, by optional subcommand, what its stub in cmd/xkmsctl
// prints in a binary built without it: the first text for --help, the second
// for a run. A family without a stub has no entry; cobra does not know it.
var stubDiagnostics = map[string][]string{
	"frost": {
		"FROST threshold signature support is not compiled in.",
		"Error: FROST support not compiled in",
	},
}

// SubcommandCompiled decides from the output and the error of
// "<subcommand> --help" whether the CLI binary was built with the optional
// subcommand. Only a command that ran to its end answers, and only its text
// says that the subcommand is absent: what the stub of that subcommand prints
// (stubDiagnostics), or cobra's unknown command error for it. The same said
// of another subcommand, as the root help does of a stub it lists, is no
// answer. Without either, exit code 0 is compiled and every failure is
// returned.
func SubcommandCompiled(subcommand, output string, err error) (bool, error) {
	if err != nil {
		if other := Refusal(err); other != nil {
			return false, other
		}
	}
	for _, diagnostic := range stubDiagnostics[subcommand] {
		if strings.Contains(output, diagnostic) {
			return false, nil
		}
	}
	if err == nil {
		return true, nil
	}
	if strings.Contains(output, fmt.Sprintf("unknown command %q", subcommand)) {
		return false, nil
	}
	return false, fmt.Errorf("%s --help failed and does not say that the command is absent: %w\noutput: %s",
		subcommand, err, strings.TrimSpace(redactOutput(output)))
}
