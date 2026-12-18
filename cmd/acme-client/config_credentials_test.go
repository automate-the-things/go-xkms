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

	"github.com/jeremyhahn/go-xkms/pkg/acme/client/service"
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
	if !errors.Is(err, errCredentialFilesUnknownKey) {
		t.Fatalf("expected errCredentialFilesUnknownKey, got: %v", err)
	}
	if !strings.Contains(err.Error(), "keyfile") {
		t.Fatalf("expected the error to name the unknown key, got: %v", err)
	}
}

// loadConfigFileWithEnv is loadConfigWithEnv for a configuration file of the
// given extension, so JSON documents are read as JSON.
func loadConfigFileWithEnv(t *testing.T, ext, body string) {
	t.Helper()
	loadConfigWithEnv(t, "")
	cfgPath := filepath.Join(t.TempDir(), "config."+ext)
	if err := os.WriteFile(cfgPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	viper.SetConfigFile(cfgPath)
	if err := viper.ReadInConfig(); err != nil {
		t.Fatalf("read config: %v", err)
	}
}

// TestBuildServiceConfig_CredentialFilesTypeRefused verifies storage
// credential files accept only a mapping of string paths: every other YAML or
// JSON type, for the mapping or for one of its paths, stops the configuration
// with an error that names the setting.
func TestBuildServiceConfig_CredentialFilesTypeRefused(t *testing.T) {
	cases := []struct {
		name, ext, body, want string
	}{
		{"yaml integer path", "yaml", "storage:\n  credential_files:\n    key_file: 42\n", "storage.credential_files.key_file"},
		{"yaml float path", "yaml", "storage:\n  credential_files:\n    key_file: 1.5\n", "storage.credential_files.key_file"},
		{"yaml boolean path", "yaml", "storage:\n  credential_files:\n    secret_file: true\n", "storage.credential_files.secret_file"},
		{"yaml list path", "yaml", "storage:\n  credential_files:\n    key_file: [a, b]\n", "storage.credential_files.key_file"},
		{"yaml mapping path", "yaml", "storage:\n  credential_files:\n    key_file:\n      path: /run/secrets/k\n", "storage.credential_files.key_file"},
		{"yaml integer mapping", "yaml", "storage:\n  credential_files: 42\n", "storage.credential_files"},
		{"yaml boolean mapping", "yaml", "storage:\n  credential_files: true\n", "storage.credential_files"},
		{"yaml list mapping", "yaml", "storage:\n  credential_files: [a, b]\n", "storage.credential_files"},
		{"json number path", "json", `{"storage":{"credential_files":{"key_file":7}}}`, "storage.credential_files.key_file"},
		{"json boolean path", "json", `{"storage":{"credential_files":{"secret_file":false}}}`, "storage.credential_files.secret_file"},
		{"json array path", "json", `{"storage":{"credential_files":{"key_file":["a"]}}}`, "storage.credential_files.key_file"},
		{"json object path", "json", `{"storage":{"credential_files":{"key_file":{"p":"a"}}}}`, "storage.credential_files.key_file"},
		{"json string mapping", "json", `{"storage":{"credential_files":"/run/secrets/k"}}`, "storage.credential_files"},
		{"json array mapping", "json", `{"storage":{"credential_files":["a"]}}`, "storage.credential_files"},
		{"json number mapping", "json", `{"storage":{"credential_files":3}}`, "storage.credential_files"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loadConfigFileWithEnv(t, tc.ext, tc.body)
			_, err := buildServiceConfig()
			if err == nil {
				t.Fatal("expected the credential_files value to be refused")
			}
			if !errors.Is(err, errCredentialFilesType) {
				t.Fatalf("expected errCredentialFilesType, got: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected the error to name %s, got: %v", tc.want, err)
			}
		})
	}
}

// TestBuildServiceConfig_NullCredentialPathRefused verifies an explicit null
// credential file path in YAML or JSON stops the configuration, rather than
// reaching the engine as the empty default and selecting the provider's
// default credentials.
func TestBuildServiceConfig_NullCredentialPathRefused(t *testing.T) {
	cases := []struct {
		name, ext, body, want string
	}{
		{"yaml null key_file", "yaml", "storage:\n  credential_files:\n    key_file: null\n", "storage.credential_files.key_file"},
		{"yaml tilde secret_file", "yaml", "storage:\n  credential_files:\n    key_file: /run/secrets/k\n    secret_file: ~\n", "storage.credential_files.secret_file"},
		{"yaml empty key_file", "yaml", "storage:\n  credential_files:\n    key_file:\n", "storage.credential_files.key_file"},
		{"json null key_file", "json", `{"storage":{"credential_files":{"key_file":null}}}`, "storage.credential_files.key_file"},
		{"json null secret_file", "json", `{"storage":{"credential_files":{"key_file":"/run/secrets/k","secret_file":null}}}`, "storage.credential_files.secret_file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loadConfigFileWithEnv(t, tc.ext, tc.body)
			_, err := buildServiceConfig()
			if err == nil {
				t.Fatal("expected an explicit null credential path to be refused")
			}
			if !errors.Is(err, errCredentialFilesType) {
				t.Fatalf("expected errCredentialFilesType, got: %v", err)
			}
			if !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "null") {
				t.Fatalf("expected the error to name %s as null, got: %v", tc.want, err)
			}
		})
	}
}

// TestBuildServiceConfig_UnknownCredentialFilesEnvironmentRefused verifies an
// environment variable under ACME_CLIENT_STORAGE_CREDENTIAL_FILES that names
// no credential file stops the configuration and is named in the error.
func TestBuildServiceConfig_UnknownCredentialFilesEnvironmentRefused(t *testing.T) {
	for _, name := range []string{
		"ACME_CLIENT_STORAGE_CREDENTIAL_FILES",
		"ACME_CLIENT_STORAGE_CREDENTIAL_FILES_KEYFILE",
		"ACME_CLIENT_STORAGE_CREDENTIAL_FILES_TOKEN_FILE",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "/run/secrets/access-key")
			loadConfigWithEnv(t, "")
			_, err := buildServiceConfig()
			if err == nil {
				t.Fatalf("expected %s to be refused", name)
			}
			if !errors.Is(err, errCredentialFilesUnknownKey) {
				t.Fatalf("expected errCredentialFilesUnknownKey, got: %v", err)
			}
			if !strings.Contains(err.Error(), name) {
				t.Fatalf("expected the error to name %s, got: %v", name, err)
			}
		})
	}
}

// TestBuildServiceConfig_SiblingEnvironmentNameIgnored verifies an
// environment variable that only shares the ACME_CLIENT_STORAGE_CREDENTIAL_FILES
// text, without a "_" boundary, is not a credential setting and does not stop
// the configuration.
func TestBuildServiceConfig_SiblingEnvironmentNameIgnored(t *testing.T) {
	for _, name := range []string{
		"ACME_CLIENT_STORAGE_CREDENTIAL_FILESET",
		"ACME_CLIENT_STORAGE_CREDENTIAL_FILES2_KEY_FILE",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(name, "unrelated")
			loadConfigWithEnv(t, "")
			if _, err := buildServiceConfig(); err != nil {
				t.Fatalf("expected %s to be ignored, got: %v", name, err)
			}
		})
	}
}

// TestBuildServiceConfig_LibraryCredentialFilesRules verifies the CLI refuses
// the malformed credential blocks pkg/acme/client/service refuses
// (storage_credentials_test.go), with the library's errors.
func TestBuildServiceConfig_LibraryCredentialFilesRules(t *testing.T) {
	cases := []struct {
		name, ext, body, want string
		wantErr               error
	}{
		{"yaml misspelled secret_file", "yaml", "storage:\n  credential_files:\n    key_file: /run/secrets/k\n    secretfile: /run/secrets/s\n", "storage.credential_files.secretfile", service.ErrStorageCredentialFilesUnknownKey},
		{"json misspelled secret_file", "json", `{"storage":{"credential_files":{"key_file":"/run/secrets/k","secretfile":"/run/secrets/s"}}}`, "storage.credential_files.secretfile", service.ErrStorageCredentialFilesUnknownKey},
		{"yaml null key_file", "yaml", "storage:\n  credential_files:\n    key_file: null\n", "storage.credential_files.key_file", service.ErrStorageCredentialFilesType},
		{"json null key_file", "json", `{"storage":{"credential_files":{"key_file":null}}}`, "storage.credential_files.key_file", service.ErrStorageCredentialFilesType},
		{"yaml number secret_file", "yaml", "storage:\n  credential_files:\n    secret_file: 42\n", "storage.credential_files.secret_file", service.ErrStorageCredentialFilesType},
		{"json number secret_file", "json", `{"storage":{"credential_files":{"secret_file":42}}}`, "storage.credential_files.secret_file", service.ErrStorageCredentialFilesType},
		{"yaml scalar block", "yaml", "storage:\n  credential_files: /run/secrets/k\n", "storage.credential_files", service.ErrStorageCredentialFilesType},
		{"json scalar block", "json", `{"storage":{"credential_files":"/run/secrets/k"}}`, "storage.credential_files", service.ErrStorageCredentialFilesType},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			loadConfigFileWithEnv(t, tc.ext, tc.body)
			_, err := buildServiceConfig()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected %v, got: %v", tc.wantErr, err)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected the error to name %s, got: %v", tc.want, err)
			}
		})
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
