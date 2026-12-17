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

	"github.com/spf13/viper"
)

// loadMalformedCredentialFiles loads a configuration whose
// storage.credential_files is a scalar path instead of the key_file /
// secret_file mapping the service configuration expects.
func loadMalformedCredentialFiles(t *testing.T) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	setDefaults()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	body := "storage:\n" +
		"  backend: local\n" +
		"  options:\n" +
		"    path: " + filepath.Join(dir, "state") + "\n" +
		"  credential_files: " + filepath.Join(dir, "secret-key") + "\n"
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(cfgPath)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatalf("read config: %v", err)
	}
}

// TestCreateService_MalformedCredentialFilesRefused verifies a configuration
// that cannot be decoded stops service creation, so the storage engine never
// opens under the provider's default credential chain in place of the
// configured credential files (issue #2597).
func TestCreateService_MalformedCredentialFilesRefused(t *testing.T) {
	loadMalformedCredentialFiles(t)

	_, err := createService()
	if err == nil {
		t.Fatal("expected createService to refuse a malformed credential_files setting")
	}
	if !strings.Contains(err.Error(), "credential_files") {
		t.Fatalf("expected the error to name credential_files, got: %v", err)
	}
}

// TestBuildServiceConfig_DecodesEachCredentialFile verifies the key_file and
// secret_file settings each decode into their own storage field.
func TestBuildServiceConfig_DecodesEachCredentialFile(t *testing.T) {
	viper.Reset()
	t.Cleanup(viper.Reset)
	setDefaults()
	viper.Set("storage.credential_files.key_file", "/run/secrets/acme-access-key")
	viper.Set("storage.credential_files.secret_file", "/run/secrets/acme-secret-key")

	cfg, err := buildServiceConfig()
	if err != nil {
		t.Fatalf("buildServiceConfig: %v", err)
	}
	if got := cfg.Storage.CredentialFiles.KeyFile; got != "/run/secrets/acme-access-key" {
		t.Errorf("KeyFile = %q", got)
	}
	if got := cfg.Storage.CredentialFiles.SecretFile; got != "/run/secrets/acme-secret-key" {
		t.Errorf("SecretFile = %q", got)
	}
}
