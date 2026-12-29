// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package migration_test

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/pkg/xkms/migration"
)

// source and destination name the backends of newService.
const (
	source      = "software"
	destination = "vault-room"
)

// softwareBackend returns a software backend with storage of its own.
func softwareBackend(t *testing.T) xkms.Backend {
	t.Helper()
	factory, ok := xkms.GetBackendFactory(xkms.BackendSoftware)
	require.True(t, ok)
	provider, err := factory(map[string]interface{}{"key_dir": "memory"})
	require.NoError(t, err)
	b, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// newService returns a service that moves keys from a software backend to
// dst, with every record store wired.
func newService(t *testing.T, dst xkms.Backend) *xkms.XKMSService {
	t.Helper()
	daos := testutil.NewMemoryDAOFactory()
	versions, err := keyversion.NewStore(daos)
	require.NoError(t, err)
	policies, err := keypolicy.NewStore(daos)
	require.NoError(t, err)
	migrations, err := migration.NewStore(daos)
	require.NoError(t, err)
	svc, err := xkms.NewService(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{source: softwareBackend(t), destination: dst},
		DefaultBackend: source,
		KeyVersions:    versions,
		KeyPolicies:    policies,
	})
	require.NoError(t, err)
	svc.SetKeyMigrationStore(migrations)
	return svc
}

// as returns the context of a caller of tenant.
func as(tenant string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{Subject: "operator@" + tenant, TenantID: tenant})
}

func generate(t *testing.T, ctx context.Context, svc *xkms.XKMSService, req transport.GenerateKeyRequest) {
	t.Helper()
	if req.Backend == "" {
		req.Backend = source
	}
	_, err := svc.GenerateKey(ctx, &req)
	require.NoError(t, err, "generate %s", req.KeyID)
}

// entries returns the plan's entries by key ID.
func entries(rec *migration.Record) map[string]migration.Key {
	byID := make(map[string]migration.Key, len(rec.Keys))
	for _, k := range rec.Keys {
		byID[k.KeyID] = k
	}
	return byID
}

// TestPlan_NamesTheFormOfEachKey plans the move of every key of a backend
// and checks each form with its reason, and that the stored plan is the one
// that was returned.
func TestPlan_NamesTheFormOfEachKey(t *testing.T) {
	ctx := as("acme")
	svc := newService(t, softwareBackend(t))
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "released", Algorithm: "ecdsa", Curve: "P-384", Exportable: true})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "held", Algorithm: "rsa", KeySize: 3072})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "secret", Algorithm: "aes-256-gcm"})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "taken", Algorithm: "ed25519", Exportable: true})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "taken", Algorithm: "ed25519", Backend: destination})

	rec, err := svc.PlanKeyMigration(ctx, &migration.Request{Selector: migration.Selector{Backend: source}, Destination: destination})
	require.NoError(t, err)
	assert.Equal(t, "acme", rec.TenantID)
	assert.Equal(t, "operator@acme", rec.CreatedBy)
	assert.False(t, rec.CreatedAt.IsZero())

	p384 := migration.Algorithm{Name: "ECDSA", Curve: "P-384"}
	rsa := migration.Algorithm{Name: "RSA", KeySize: 3072}
	aes := migration.Algorithm{Name: "aes256-gcm"}
	assert.Equal(t, []migration.Key{
		{Backend: source, KeyID: "held", Version: 1, Algorithm: rsa, Form: migration.FormRenew, NewAlgorithm: &rsa,
			Reason: "the key is not exportable", DependentsUnknown: true},
		{Backend: source, KeyID: "released", Version: 1, Algorithm: p384, Form: migration.FormCopy},
		{Backend: source, KeyID: "secret", Version: 1, Algorithm: aes, Form: migration.FormRenew, NewAlgorithm: &aes,
			Reason: "the key is not exportable"},
		{Backend: source, KeyID: "taken", Version: 1, Algorithm: migration.Algorithm{Name: "Ed25519"}, Form: migration.FormNotMovable,
			Reason: `backend "vault-room" already has a key of this name`},
	}, rec.Keys)

	stored, err := svc.GetKeyMigration(ctx, rec.ID)
	require.NoError(t, err)
	assert.True(t, rec.CreatedAt.Equal(stored.CreatedAt))
	stored.CreatedAt = rec.CreatedAt
	assert.Equal(t, rec, stored)

	listed, err := svc.ListKeyMigrations(ctx)
	require.NoError(t, err)
	require.Len(t, listed, 1)
	assert.Equal(t, rec.ID, listed[0].ID)
}

// TestPlan_NewAlgorithm plans the retirement of an algorithm within one
// backend: only the keys of the old algorithm are named, each as a new
// version, and a key already under the new one is not in the plan.
func TestPlan_NewAlgorithm(t *testing.T) {
	ctx := as("acme")
	svc := newService(t, softwareBackend(t))
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "old", Algorithm: "rsa", KeySize: 2048, Exportable: true})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "new", Algorithm: "ecdsa", Curve: "P-256"})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "secret", Algorithm: "aes-256-gcm"})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "opens", Algorithm: "rsa", KeySize: 2048, KeyType: "encryption"})

	rec, err := svc.PlanKeyMigration(ctx, &migration.Request{
		Selector:     migration.Selector{Backend: source},
		Destination:  source,
		NewAlgorithm: &migration.Algorithm{Name: "ecdsa"},
	})
	require.NoError(t, err)
	p256 := migration.Algorithm{Name: "ECDSA", Curve: "P-256"}
	assert.Equal(t, &p256, rec.NewAlgorithm, "the plan records the algorithm a new key gets")

	byID := entries(rec)
	assert.NotContains(t, byID, "new")
	assert.Equal(t, migration.FormRenew, byID["old"].Form)
	assert.Equal(t, &p256, byID["old"].NewAlgorithm)
	assert.Equal(t, "the algorithm changes from RSA 2048 to ECDSA P-256", byID["old"].Reason)
	assert.Equal(t, migration.FormNotMovable, byID["secret"].Form)
	assert.Equal(t, migration.FormNotMovable, byID["opens"].Form, "a signing key does not open what an encryption key opens")

	_, err = svc.PlanKeyMigration(ctx, &migration.Request{Destination: destination, NewAlgorithm: &migration.Algorithm{Name: "no-such"}})
	require.ErrorIs(t, err, xkms.ErrUnsupportedKeyAlgorithm)
}

// state is what a plan could change: the keys of both backends as listed and
// the versions of each key.
func state(t *testing.T, ctx context.Context, svc *xkms.XKMSService) map[string]any {
	t.Helper()
	all := map[string]any{}
	for _, backend := range []string{source, destination} {
		resp, err := svc.ListKeys(ctx, backend)
		require.NoError(t, err)
		all[backend] = resp
		for _, key := range resp.Keys {
			versions, err := svc.ListKeyVersions(ctx, &transport.ListKeyVersionsRequest{Backend: backend, KeyID: key.KeyID})
			require.NoError(t, err)
			all[backend+"/"+key.KeyID] = versions
		}
	}
	return all
}

// TestPlan_ChangesNothing proves planning a copy and a new version leaves
// both backends and the versions of every key as they were.
func TestPlan_ChangesNothing(t *testing.T) {
	ctx := as("acme")
	svc := newService(t, softwareBackend(t))
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "copied", Algorithm: "ecdsa", Exportable: true})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "renewed", Algorithm: "ecdsa"})
	generate(t, ctx, svc, transport.GenerateKeyRequest{KeyID: "present", Algorithm: "ecdsa", Backend: destination})
	before := state(t, ctx, svc)
	require.Len(t, before, 5, "two listings and three keys")

	rec, err := svc.PlanKeyMigration(ctx, &migration.Request{Destination: destination})
	require.NoError(t, err)
	require.Equal(t, migration.FormCopy, entries(rec)["copied"].Form)
	require.Equal(t, migration.FormRenew, entries(rec)["renewed"].Form)
	assert.Equal(t, before, state(t, ctx, svc))
}

// TestPlan_OtherTenantIsAbsent proves a plan names only the caller's
// tenant's keys, whatever the selector says, that a name another tenant
// holds in the destination is free, and that another tenant cannot read the
// plan.
func TestPlan_OtherTenantIsAbsent(t *testing.T) {
	acme, globex := as("acme"), as("globex")
	svc := newService(t, softwareBackend(t))
	generate(t, acme, svc, transport.GenerateKeyRequest{KeyID: "shared-name", Algorithm: "ecdsa"})
	generate(t, globex, svc, transport.GenerateKeyRequest{KeyID: "shared-name", Algorithm: "ecdsa", Backend: destination})
	generate(t, globex, svc, transport.GenerateKeyRequest{KeyID: "globex-only", Algorithm: "ecdsa"})

	rec, err := svc.PlanKeyMigration(acme, &migration.Request{Destination: destination})
	require.NoError(t, err)
	require.Len(t, rec.Keys, 1)
	assert.Equal(t, "shared-name", rec.Keys[0].KeyID)
	assert.Equal(t, migration.FormRenew, rec.Keys[0].Form)

	_, err = svc.PlanKeyMigration(acme, &migration.Request{Selector: migration.Selector{NamePrefix: "globex"}, Destination: destination})
	require.ErrorIs(t, err, migration.ErrNoKeysSelected)

	for name, ctx := range map[string]context.Context{"another tenant": globex, "the system tenant": as("system")} {
		_, err = svc.GetKeyMigration(ctx, rec.ID)
		var notFound *migration.NotFoundError
		require.ErrorAs(t, err, &notFound, name)
		assert.Equal(t, rec.ID, notFound.ID)
		listed, err := svc.ListKeyMigrations(ctx)
		require.NoError(t, err)
		assert.Empty(t, listed, name)
	}
}
