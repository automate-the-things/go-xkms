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
	"os"
	"path/filepath"
	"testing"
)

func commandByName(t *testing.T, name string) CommandDefinition {
	t.Helper()
	for _, cmd := range AllCommands() {
		if cmd.Name == name {
			return cmd
		}
	}
	t.Fatalf("command %s not in AllCommands", name)
	return CommandDefinition{}
}

func writeWorkFile(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// A key-unwrap cell passes only when unwrapped.bin holds the seeded material.
func TestKeyUnwrap_VerifiesUnwrappedMaterial(t *testing.T) {
	cmd := commandByName(t, "key-unwrap")
	if cmd.VerifyOutput == nil {
		t.Fatal("key-unwrap has no VerifyOutput: an empty or corrupted unwrap passes the matrix")
	}
	material := []byte("0123456789abcdef0123456789abcdef")
	cases := []struct {
		name      string
		unwrapped []byte
		write     bool
		wantErr   bool
	}{
		{"matches", material, true, false},
		{"empty", []byte{}, true, true},
		{"corrupted", []byte("0123456789abcdef0123456789abcdeX"), true, true},
		{"missing", nil, false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			writeWorkFile(t, dir, MatrixKeyMaterialFile, material)
			if tc.write {
				writeWorkFile(t, dir, "unwrapped.bin", tc.unwrapped)
			}
			err := cmd.VerifyOutput(dir)
			if (err != nil) != tc.wantErr {
				t.Fatalf("VerifyOutput err = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

// A key-export cell passes only when exported.json carries nonempty wrapped material.
func TestKeyExport_VerifiesWrappedMaterial(t *testing.T) {
	cmd := commandByName(t, "key-export")
	if cmd.VerifyOutput == nil {
		t.Fatal("key-export has no VerifyOutput: an empty export passes the matrix")
	}
	cases := []struct {
		name    string
		data    string
		write   bool
		wantErr bool
	}{
		{"wrapped", `{"WrappedKey":"AQIDBA==","Algorithm":"RSA_AES_KEY_WRAP_SHA_256"}`, true, false},
		{"empty wrapped key", `{"WrappedKey":"","Algorithm":"RSA_AES_KEY_WRAP_SHA_256"}`, true, true},
		{"no wrapped key", `{"Algorithm":"RSA_AES_KEY_WRAP_SHA_256"}`, true, true},
		{"not json", `not json`, true, true},
		{"missing", "", false, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.write {
				writeWorkFile(t, dir, "exported.json", []byte(tc.data))
			}
			err := cmd.VerifyOutput(dir)
			if (err != nil) != tc.wantErr {
				t.Fatalf("VerifyOutput err = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

// Every category AllCommands uses is a family the matrix enumerates.
func TestCommandFamilies_CoverAllCommandCategories(t *testing.T) {
	families := map[CommandCategory]bool{}
	for _, c := range CommandFamilies() {
		families[c] = true
	}
	for _, cmd := range AllCommands() {
		if !families[cmd.Category] {
			t.Errorf("command %s: category %q is missing from CommandFamilies", cmd.Name, cmd.Category)
		}
	}
}
