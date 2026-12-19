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

package service

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/jeremyhahn/go-xkms/internal/acmecredfiles"
)

// storageCredentialFilesMalformed lists credential blocks every decoding path
// refuses. cmd/acme-client tests the same documents through the CLI.
var storageCredentialFilesMalformed = []struct {
	name, yamlBody, jsonBody, want string
	wantErr                        error
}{
	{
		"misspelled secret_file",
		"credential_files:\n  key_file: /run/secrets/k\n  secretfile: /run/secrets/s\n",
		`{"credential_files":{"key_file":"/run/secrets/k","secretfile":"/run/secrets/s"}}`,
		"storage.credential_files.secretfile", acmecredfiles.ErrUnknownKey,
	},
	{
		"null key_file",
		"credential_files:\n  key_file: null\n",
		`{"credential_files":{"key_file":null}}`,
		"storage.credential_files.key_file", acmecredfiles.ErrType,
	},
	{
		"number secret_file",
		"credential_files:\n  secret_file: 42\n",
		`{"credential_files":{"secret_file":42}}`,
		"storage.credential_files.secret_file", acmecredfiles.ErrType,
	},
	{
		"conflicting key_file and KEY_FILE",
		"credential_files:\n  key_file: /run/secrets/k\n  KEY_FILE: /run/secrets/other\n",
		`{"credential_files":{"key_file":"/run/secrets/k","KEY_FILE":"/run/secrets/other"}}`,
		"storage.credential_files.KEY_FILE", acmecredfiles.ErrUnknownKey,
	},
	{
		"scalar block",
		"credential_files: /run/secrets/k\n",
		`{"credential_files":"/run/secrets/k"}`,
		"storage.credential_files", acmecredfiles.ErrType,
	},
}

func checkStorageCredentialFilesErr(t *testing.T, err, wantErr error, want string) {
	t.Helper()
	if err == nil {
		t.Fatal("expected the credential block to be refused")
	}
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected %v, got: %v", wantErr, err)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("expected the error to name %s, got: %v", want, err)
	}
}

// TestStorageConfig_YAMLRefusesMalformedCredentialFiles verifies a library
// caller decoding YAML into StorageConfig gets the same refusals as the CLI.
func TestStorageConfig_YAMLRefusesMalformedCredentialFiles(t *testing.T) {
	for _, tc := range storageCredentialFilesMalformed {
		t.Run(tc.name, func(t *testing.T) {
			var cfg StorageConfig
			err := yaml.Unmarshal([]byte(tc.yamlBody), &cfg)
			checkStorageCredentialFilesErr(t, err, tc.wantErr, tc.want)
		})
	}
}

// TestStorageConfig_JSONRefusesMalformedCredentialFiles verifies a library
// caller decoding JSON into StorageConfig gets the same refusals as the CLI.
func TestStorageConfig_JSONRefusesMalformedCredentialFiles(t *testing.T) {
	for _, tc := range storageCredentialFilesMalformed {
		t.Run(tc.name, func(t *testing.T) {
			var cfg StorageConfig
			err := json.Unmarshal([]byte(tc.jsonBody), &cfg)
			checkStorageCredentialFilesErr(t, err, tc.wantErr, tc.want)
		})
	}
}

// TestDecodeStorageCredentialFiles_RefusesMalformed verifies the shared
// decoder the CLI also uses refuses the same blocks.
func TestDecodeStorageCredentialFiles_RefusesMalformed(t *testing.T) {
	for _, tc := range storageCredentialFilesMalformed {
		t.Run(tc.name, func(t *testing.T) {
			var doc map[string]interface{}
			if err := json.Unmarshal([]byte(tc.jsonBody), &doc); err != nil {
				t.Fatal(err)
			}
			_, err := decodeStorageCredentialFiles(doc["credential_files"])
			checkStorageCredentialFilesErr(t, err, tc.wantErr, tc.want)
		})
	}
}

// TestStorageConfig_DecodesCredentialFiles verifies well-formed and absent
// credential blocks still decode through YAML and JSON.
func TestStorageConfig_DecodesCredentialFiles(t *testing.T) {
	var y StorageConfig
	if err := yaml.Unmarshal([]byte("backend: s3\ncredential_files:\n  key_file: /k\n  secret_file: /s\n"), &y); err != nil {
		t.Fatalf("yaml: %v", err)
	}
	var j StorageConfig
	if err := json.Unmarshal([]byte(`{"backend":"s3","credential_files":{"key_file":"/k","secret_file":"/s"}}`), &j); err != nil {
		t.Fatalf("json: %v", err)
	}
	want := StorageCredentialFiles{KeyFile: "/k", SecretFile: "/s"}
	if y.CredentialFiles != want || j.CredentialFiles != want {
		t.Fatalf("got yaml %+v json %+v, want %+v", y.CredentialFiles, j.CredentialFiles, want)
	}
	var absent StorageConfig
	if err := yaml.Unmarshal([]byte("backend: s3\ncredential_files: null\n"), &absent); err != nil {
		t.Fatalf("yaml null block: %v", err)
	}
	if err := json.Unmarshal([]byte(`{"backend":"s3","credential_files":null}`), &absent); err != nil {
		t.Fatalf("json null block: %v", err)
	}
	if absent.CredentialFiles != (StorageCredentialFiles{}) {
		t.Fatalf("null block decoded to %+v", absent.CredentialFiles)
	}
}
