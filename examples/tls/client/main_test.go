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

// runMain runs main() with its files under the test's own temporary directory
// and returns what it printed. It fails the test when main() leaves a file
// there.
func runMain(t *testing.T) string {
	t.Helper()

	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)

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

	left, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("read temporary directory: %v", err)
	}
	if len(left) != 0 {
		t.Errorf("main left %d entries behind, the first is %s", len(left), left[0].Name())
	}

	printed, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read output file: %v", err)
	}
	return string(printed)
}

// TestMain_RunsToEnd proves the client's requests reach a server that requires
// its certificate and that the example reaches its last step. The example starts
// that server itself, on a free port.
func TestMain_RunsToEnd(t *testing.T) {
	printed := runMain(t)

	for _, want := range []string{
		"GET request succeeded: 200 OK\n   Body: client certificate accepted\n   TLS Version: TLS 1.3",
		"POST request succeeded: 200 OK\n   Body: client certificate accepted",
		"Certificate verified successfully",
		"TLS client examples completed successfully!",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("output does not contain %q:\n%s", want, printed)
		}
	}
}
