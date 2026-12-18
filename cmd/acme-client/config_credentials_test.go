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
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

// loadConfigWithEnv resets viper, wires the ACME_CLIENT environment the way
// initConfig does, and reads body as the configuration file when non-empty.
func loadConfigWithEnv(t *testing.T, body string) {
	t.Helper()
	viper.Reset()
	t.Cleanup(viper.Reset)
	setDefaults()
	viper.SetEnvPrefix("ACME_CLIENT")
	viper.SetEnvKeyReplacer(strings.NewReplacer("-", "_", ".", "_"))
	viper.AutomaticEnv()
	if body == "" {
		return
	}
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(cfgPath)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatalf("read config: %v", err)
	}
}

// TestBuildServiceConfig_CredentialFilesFromEnvironment verifies credential
// file paths set only through the environment reach the storage settings.
func TestBuildServiceConfig_CredentialFilesFromEnvironment(t *testing.T) {
	t.Setenv("ACME_CLIENT_STORAGE_CREDENTIAL_FILES_KEY_FILE", "/run/secrets/env-access-key")
	t.Setenv("ACME_CLIENT_STORAGE_CREDENTIAL_FILES_SECRET_FILE", "/run/secrets/env-secret-key")
	loadConfigWithEnv(t, "")

	cfg, err := buildServiceConfig()
	if err != nil {
		t.Fatalf("buildServiceConfig: %v", err)
	}
	if got := cfg.Storage.CredentialFiles.KeyFile; got != "/run/secrets/env-access-key" {
		t.Errorf("KeyFile = %q", got)
	}
	if got := cfg.Storage.CredentialFiles.SecretFile; got != "/run/secrets/env-secret-key" {
		t.Errorf("SecretFile = %q", got)
	}
}

// TestBuildServiceConfig_CredentialFilesFileAndEnvironment verifies a path
// from the environment and a path from the configuration file both apply.
func TestBuildServiceConfig_CredentialFilesFileAndEnvironment(t *testing.T) {
	t.Setenv("ACME_CLIENT_STORAGE_CREDENTIAL_FILES_SECRET_FILE", "/run/secrets/env-secret-key")
	loadConfigWithEnv(t, "storage:\n"+
		"  backend: local\n"+
		"  credential_files:\n"+
		"    key_file: /run/secrets/file-access-key\n")

	cfg, err := buildServiceConfig()
	if err != nil {
		t.Fatalf("buildServiceConfig: %v", err)
	}
	if got := cfg.Storage.CredentialFiles.KeyFile; got != "/run/secrets/file-access-key" {
		t.Errorf("KeyFile = %q", got)
	}
	if got := cfg.Storage.CredentialFiles.SecretFile; got != "/run/secrets/env-secret-key" {
		t.Errorf("SecretFile = %q", got)
	}
}

// TestBuildServiceConfig_UnknownCredentialFilesKeyRefused verifies a key
// inside credential_files that names no credential file stops the
// configuration, rather than leaving the provider's default credentials in
// effect.
func TestBuildServiceConfig_UnknownCredentialFilesKeyRefused(t *testing.T) {
	loadConfigWithEnv(t, "storage:\n"+
		"  backend: local\n"+
		"  credential_files:\n"+
		"    keyfile: /run/secrets/access-key\n"+
		"    secret_file: /run/secrets/secret-key\n")

	_, err := buildServiceConfig()
	if err == nil {
		t.Fatal("expected an unknown credential_files key to be refused")
	}
	if !strings.Contains(err.Error(), "keyfile") {
		t.Fatalf("expected the error to name the unknown key, got: %v", err)
	}
}

// TestBuildServiceConfig_UnrelatedDecodeErrorKeepsStartup verifies a setting
// outside storage.credential_files that cannot be decoded keeps the earlier
// behaviour: the configuration is still built, credential files included.
func TestBuildServiceConfig_UnrelatedDecodeErrorKeepsStartup(t *testing.T) {
	loadConfigWithEnv(t, "accounts: 42\n"+
		"storage:\n"+
		"  backend: local\n"+
		"  credential_files:\n"+
		"    key_file: /run/secrets/access-key\n")

	cfg, err := buildServiceConfig()
	if err != nil {
		t.Fatalf("buildServiceConfig: %v", err)
	}
	if got := cfg.Storage.CredentialFiles.KeyFile; got != "/run/secrets/access-key" {
		t.Errorf("KeyFile = %q", got)
	}
}

// TestRunRoot_GUIStartFailureIsAnError verifies the bare command returns the
// error when the desktop GUI cannot start, so the process exits non-zero.
func TestRunRoot_GUIStartFailureIsAnError(t *testing.T) {
	want := errors.New("decode storage.credential_files: unknown key")
	cmd := &cobra.Command{Use: "trusted-acme-client"}
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})

	err := runRoot(cmd, true, func() error { return want })
	if !errors.Is(err, want) {
		t.Fatalf("expected the GUI start error, got: %v", err)
	}
}

// TestRunRoot_GUIStartsCleanly verifies a GUI that starts and exits cleanly
// returns no error.
func TestRunRoot_GUIStartsCleanly(t *testing.T) {
	cmd := &cobra.Command{Use: "trusted-acme-client"}
	if err := runRoot(cmd, true, func() error { return nil }); err != nil {
		t.Fatalf("runRoot: %v", err)
	}
}
