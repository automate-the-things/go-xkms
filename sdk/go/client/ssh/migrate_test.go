// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package ssh_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/ssh/keys"
	"github.com/jeremyhahn/go-xkms/pkg/ssh/scope"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	sdkssh "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

const legacyPinKey = "acme/ssh/users/alice/known_hosts/example.com"

func TestMigrateLegacyStores_MovesAndReadsBack(t *testing.T) {
	ctx := t.Context()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	hostKey, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	data, err := json.Marshal(map[string]any{
		"v": 1, "scope": "user", "owner": "alice", "host": "example.com",
		"fp": keys.Fingerprint(hostKey), "algo": hostKey.Type(), "pub": hostKey.Marshal(),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	legacy := storage.New()
	if err := legacy.Put(ctx, legacyPinKey, data); err != nil {
		t.Fatalf("seed: %v", err)
	}
	daos := testutil.NewMemoryDAOFactory()

	report, err := sdkssh.MigrateLegacyStores(ctx, legacy, daos)
	if err != nil || report != (sdkssh.MigrateReport{Migrated: 1}) {
		t.Fatalf("MigrateLegacyStores = %+v, %v", report, err)
	}
	stores, err := sdkssh.NewStores(daos)
	if err != nil {
		t.Fatalf("NewStores: %v", err)
	}
	acme, err := stores.Partition("acme")
	if err != nil {
		t.Fatalf("Partition: %v", err)
	}
	if _, err := acme.KnownHosts.Get(ctx, scope.User, "alice", "example.com"); err != nil {
		t.Fatalf("migrated pin: %v", err)
	}
	if exists, err := legacy.Exists(ctx, legacyPinKey); err != nil || exists {
		t.Fatalf("old key exists = %v, %v; want it deleted", exists, err)
	}

	report, err = sdkssh.MigrateLegacyStores(ctx, legacy, daos)
	if err != nil || report != (sdkssh.MigrateReport{}) {
		t.Fatalf("second MigrateLegacyStores = %+v, %v; want nothing migrated", report, err)
	}
}

func TestMigrateLegacyStores_CorruptRecord(t *testing.T) {
	ctx := t.Context()
	legacy := storage.New()
	if err := legacy.Put(ctx, legacyPinKey, []byte(`{`)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	report, err := sdkssh.MigrateLegacyStores(ctx, legacy, testutil.NewMemoryDAOFactory())
	var failed *sdkssh.MigrateRecordsFailedError
	var record *sdkssh.MigrateRecordError
	if !errors.As(err, &failed) || !errors.As(err, &record) || record.Path != legacyPinKey || report.Failed != 1 {
		t.Fatalf("MigrateLegacyStores = %+v, %v; want one failed record", report, err)
	}
	if exists, err := legacy.Exists(ctx, legacyPinKey); err != nil || !exists {
		t.Fatalf("old key exists = %v, %v; want it kept", exists, err)
	}
}

func TestMigrateLegacyStores_RefusesATenantPrefixedSource(t *testing.T) {
	ctx := t.Context()
	inner := storage.New()
	// Through the view this acme record reads as a system one.
	acmeKey := legacyPinKey
	if err := inner.Put(ctx, acmeKey, []byte(`{`)); err != nil {
		t.Fatalf("seed: %v", err)
	}
	view, err := storage.NewPrefixBackend(inner, "acme/")
	if err != nil {
		t.Fatalf("NewPrefixBackend: %v", err)
	}
	report, err := sdkssh.MigrateLegacyStores(ctx, view, testutil.NewMemoryDAOFactory())
	if !errors.Is(err, sdkssh.ErrMigratePartitionedSource) || report != (sdkssh.MigrateReport{}) {
		t.Fatalf("MigrateLegacyStores(prefixed view) = %+v, %v; want ErrMigratePartitionedSource", report, err)
	}
	if exists, err := inner.Exists(ctx, acmeKey); err != nil || !exists {
		t.Fatalf("old key exists = %v, %v; want it kept", exists, err)
	}
}

func TestMigrateLegacyNamespaceStores_MigratesTheSSHNamespaceUnderRoot(t *testing.T) {
	ctx := t.Context()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	hostKey, err := gossh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("public key: %v", err)
	}
	data, err := json.Marshal(map[string]any{
		"v": 1, "scope": "user", "owner": "alice", "host": "example.com",
		"fp": keys.Fingerprint(hostKey), "algo": hostKey.Type(), "pub": hostKey.Marshal(),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	mem := storage.New()
	// The view xkey/pkg/sshstore.ResolveBackend returns when the barrier is active.
	view, err := storage.NewPrefixBackend(mem, "ssh/")
	if err != nil {
		t.Fatalf("NewPrefixBackend: %v", err)
	}
	if err := view.Put(ctx, legacyPinKey, data); err != nil {
		t.Fatalf("seed: %v", err)
	}
	daos := testutil.NewMemoryDAOFactory()

	// MigrateLegacyStores cannot tell the namespace view from a tenant view.
	report, err := sdkssh.MigrateLegacyStores(ctx, view, daos)
	if !errors.Is(err, sdkssh.ErrMigratePartitionedSource) || report != (sdkssh.MigrateReport{}) {
		t.Fatalf("MigrateLegacyStores(ssh/ view) = %+v, %v; want ErrMigratePartitionedSource", report, err)
	}
	// A prefixed root is refused too: the entry point builds the view itself.
	if report, err := sdkssh.MigrateLegacyNamespaceStores(ctx, view, daos); !errors.Is(err, sdkssh.ErrMigratePartitionedSource) || report != (sdkssh.MigrateReport{}) {
		t.Fatalf("MigrateLegacyNamespaceStores(prefixed root) = %+v, %v; want ErrMigratePartitionedSource", report, err)
	}

	report, err = sdkssh.MigrateLegacyNamespaceStores(ctx, mem, daos)
	if err != nil || report != (sdkssh.MigrateReport{Migrated: 1}) {
		t.Fatalf("MigrateLegacyNamespaceStores(root) = %+v, %v", report, err)
	}
	stores, err := sdkssh.NewStores(daos)
	if err != nil {
		t.Fatalf("NewStores: %v", err)
	}
	acme, err := stores.Partition("acme")
	if err != nil {
		t.Fatalf("Partition: %v", err)
	}
	if _, err := acme.KnownHosts.Get(ctx, scope.User, "alice", "example.com"); err != nil {
		t.Fatalf("migrated pin: %v", err)
	}
	if left, err := mem.List(ctx, ""); err != nil || len(left) != 0 {
		t.Fatalf("old store keeps %v, %v; want nothing", left, err)
	}
}
