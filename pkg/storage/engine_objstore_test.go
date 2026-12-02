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

package storage

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
)

// TestOpenEngineObjstoreLocal verifies object storage is a first-class engine:
// a storage.Backend over the objstore "local" provider round-trips Put/Get/List,
// so the same DAOs persist to object storage as they do to file/pebble.
func TestOpenEngineObjstoreLocal(t *testing.T) {
	ctx := context.Background()
	b, err := OpenEngine(EngineConfig{Kind: EngineObjstore, Provider: "local", Options: map[string]string{"path": t.TempDir()}})
	if err != nil {
		t.Fatalf("OpenEngine(objstore/local): %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	if err := b.Put(ctx, "acme/accounts/1", []byte("acct")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if got, err := b.Get(ctx, "acme/accounts/1"); err != nil || string(got) != "acct" {
		t.Fatalf("Get = %q, %v; want acct", got, err)
	}
	if keys, err := b.List(ctx, "acme/accounts/"); err != nil || len(keys) != 1 {
		t.Fatalf("List = %v, %v; want 1 key", keys, err)
	}
}

// TestOpenEngineObjstoreDefaultsProviderLocal verifies an empty provider
// defaults to the always-available "local" provider.
func TestOpenEngineObjstoreDefaultsProviderLocal(t *testing.T) {
	b, err := OpenEngine(EngineConfig{Kind: EngineObjstore, Options: map[string]string{"path": t.TempDir()}})
	if err != nil {
		t.Fatalf("OpenEngine(objstore, empty provider): %v", err)
	}
	_ = b.Close()
}

// writeCredentialFile writes one owner-only credential file and returns its path.
func writeCredentialFile(t *testing.T, name, value string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// TestOpenEngineObjstoreExplicitCredentialsViaFiles verifies an explicit
// S3 credential reaches the provider through credential files.
func TestOpenEngineObjstoreExplicitCredentialsViaFiles(t *testing.T) {
	b, err := OpenEngine(EngineConfig{
		Kind:     EngineObjstore,
		Provider: "s3",
		Options: map[string]string{
			"bucket":   "xkms-test",
			"region":   "us-east-1",
			"endpoint": "http://127.0.0.1:1",
		},
		CredentialFiles: ObjstoreCredentialFiles{
			KeyFile:    writeCredentialFile(t, "access-key", "AKIAEXAMPLEKEY"),
			SecretFile: writeCredentialFile(t, "secret-key", "example-secret-access-key"),
		},
	})
	if err != nil {
		t.Fatalf("OpenEngine(objstore/s3 with credential files): %v", err)
	}
	_ = b.Close()
}

// TestOpenEngineObjstoreForwardsCredentialFiles verifies the credential files
// reach go-qrdb: the local provider reads no credential and refuses them.
func TestOpenEngineObjstoreForwardsCredentialFiles(t *testing.T) {
	_, err := OpenEngine(EngineConfig{
		Kind:     EngineObjstore,
		Provider: "local",
		Options:  map[string]string{"path": t.TempDir()},
		CredentialFiles: ObjstoreCredentialFiles{
			SecretFile: writeCredentialFile(t, "secret-key", "example-secret"),
		},
	})
	var ignored *qrdbstorage.ObjStoreCredentialIgnoredError
	if !errors.As(err, &ignored) {
		t.Fatalf("OpenEngine(objstore/local with credential files) = %v, want ObjStoreCredentialIgnoredError", err)
	}
}

// TestOpenEngineObjstoreRefusesInlineCredentials verifies an inline secret in
// the provider settings is refused in favour of credential files.
func TestOpenEngineObjstoreRefusesInlineCredentials(t *testing.T) {
	_, err := OpenEngine(EngineConfig{
		Kind:     EngineObjstore,
		Provider: "s3",
		Options: map[string]string{
			"bucket":    "xkms-test",
			"region":    "us-east-1",
			"accessKey": "AKIAEXAMPLEKEY",
			"secretKey": "example-secret-access-key",
		},
	})
	var setting *qrdbstorage.ObjStoreCredentialSettingError
	if !errors.As(err, &setting) {
		t.Fatalf("OpenEngine(objstore/s3 with inline credentials) = %v, want ObjStoreCredentialSettingError", err)
	}
}
