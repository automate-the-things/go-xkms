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

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// runMain runs main() with its key directory under the test's own temporary
// directory and returns what it printed.
func runMain(t *testing.T) string {
	t.Helper()

	t.Setenv("TMPDIR", t.TempDir())

	outPath := filepath.Join(t.TempDir(), "stdout")
	out, err := os.Create(outPath)
	if err != nil {
		t.Fatalf("create output file: %v", err)
	}
	stdout := os.Stdout
	os.Stdout = out
	defer func() {
		os.Stdout = stdout
		_ = out.Close()
	}()

	main()

	printed, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	return string(printed)
}

// TestMain_RunsToEnd proves the example creates its three certificates,
// verifies the chain they form and reaches its last step.
func TestMain_RunsToEnd(t *testing.T) {
	printed := runMain(t)

	for _, want := range []string{
		"Certificate chain verified successfully",
		"Chain 1: server.example.com -> Example Intermediate CA -> Example Root CA",
		"Certificate chain management completed successfully!",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("output does not contain %q:\n%s", want, printed)
		}
	}
}

// TestMain_PathValidationMatchesGo proves each path validation scenario ends as
// the example says it does. An intermediate in the root pool is a trust anchor,
// so the third scenario verifies.
func TestMain_PathValidationMatchesGo(t *testing.T) {
	printed := runMain(t)

	if strings.Contains(printed, "unexpected") {
		t.Errorf("a scenario did not end as the example expects:\n%s", printed)
	}
	_, scenario3, found := strings.Cut(printed, "Scenario 3:")
	if !found {
		t.Fatalf("output has no scenario 3:\n%s", printed)
	}
	if want := "Verification succeeded: the chain ends at Example Intermediate CA"; !strings.Contains(scenario3, want) {
		t.Errorf("scenario 3 does not contain %q:\n%s", want, scenario3)
	}
}
