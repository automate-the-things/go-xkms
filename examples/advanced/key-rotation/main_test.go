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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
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

// TestMain_RunsToEnd proves the example runs each rotation strategy, checks that
// the rotated keys are new ones and reaches its last step.
func TestMain_RunsToEnd(t *testing.T) {
	printed := runMain(t)

	for _, want := range []string{
		"Public key differs from the one before the rotation",
		"Found 3 versioned keys",
		"Green key operational",
		"Compromised key replaced: the public key differs",
		"New key operational",
		"All key rotation examples completed successfully!",
	} {
		if !strings.Contains(printed, want) {
			t.Errorf("output does not contain %q:\n%s", want, printed)
		}
	}
}

// TestVerifyRotated proves the rotation check fails when the stored key is the
// one from before the rotation, or is not the key the rotation returned.
func TestVerifyRotated(t *testing.T) {
	newKey := func() crypto.PrivateKey {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate key: %v", err)
		}
		return key
	}
	before, rotated, other := newKey(), newKey(), newKey()

	for _, tc := range []struct {
		name            string
		rotated, stored crypto.PrivateKey
		want            error
	}{
		{"rotated", rotated, rotated, nil},
		{"rotation returned the old key", before, before, errKeyNotRotated},
		{"old key still stored", rotated, before, errKeyNotRotated},
		{"another key stored", rotated, other, errNotTheNewKey},
		{"not a key", rotated, "text", errNotECDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := verifyRotated(before, tc.rotated, tc.stored); !errors.Is(err, tc.want) {
				t.Errorf("verifyRotated = %v, want %v", err, tc.want)
			}
		})
	}
}
