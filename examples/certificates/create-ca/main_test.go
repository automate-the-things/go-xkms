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
	"crypto/sha256"
	"encoding/hex"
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

// TestMain_RunsToEnd proves the example creates, stores and verifies its CA
// certificate and reaches its last step.
func TestMain_RunsToEnd(t *testing.T) {
	printed := runMain(t)

	for _, want := range []string{
		"CA certificate verified successfully",
		"Certificate Authority created successfully!",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("output does not contain %q:\n%s", want, printed)
		}
	}
}

// TestMain_PrintsFingerprint proves the printed fingerprint has the length of a
// SHA-256 sum.
func TestMain_PrintsFingerprint(t *testing.T) {
	printed := runMain(t)

	_, rest, found := strings.Cut(printed, "SHA-256: ")
	if !found {
		t.Fatalf("output has no fingerprint:\n%s", printed)
	}
	fingerprint, _, _ := strings.Cut(rest, "\n")
	sum, err := hex.DecodeString(fingerprint)
	if err != nil {
		t.Fatalf("fingerprint %q is not hexadecimal: %v", fingerprint, err)
	}
	if len(sum) != sha256.Size {
		t.Errorf("fingerprint has %d bytes, want %d", len(sum), sha256.Size)
	}
}
