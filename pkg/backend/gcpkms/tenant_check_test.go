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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// tenantAttrs is adoptRSAAttrs for a key of tenant.
func tenantAttrs(cn, tenant string) *types.KeyAttributes {
	attrs := adoptRSAAttrs(cn)
	attrs.TenantID = tenant
	return attrs
}

// TestTenantCheck_OtherTenantRefused checks that a key tenant-a created is
// refused to tenant-b and to the system tenant on get, sign, decrypt,
// rotate and delete with ErrMetadataStorage (the AWS KMS backend's error),
// and that the key and its record are still there for tenant-a afterwards
// (go-xkms#3322).
func TestTenantCheck_OtherTenantRefused(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, newAdoptKMS())
	owner := tenantAttrs("shared-name", "tenant-a")
	_, err := b.GenerateRSA(ctx, owner)
	require.NoError(t, err)

	digest := sha256.Sum256([]byte("payload"))
	for _, caller := range []*types.KeyAttributes{tenantAttrs("shared-name", "tenant-b"), tenantAttrs("shared-name", "")} {
		_, err = b.GetKey(ctx, caller)
		require.ErrorIs(t, err, ErrMetadataStorage, "GetKey as %q", caller.TenantID)
		_, err = b.Get(caller, backend.FSEXT_PUBLIC_PEM)
		require.ErrorIs(t, err, ErrMetadataStorage, "Get as %q", caller.TenantID)
		_, err = b.Signer(ctx, caller)
		require.ErrorIs(t, err, ErrMetadataStorage, "Signer as %q", caller.TenantID)
		_, err = b.Sign(caller, digest[:], crypto.SHA256)
		require.ErrorIs(t, err, ErrMetadataStorage, "Sign as %q", caller.TenantID)
		_, err = b.Decrypter(ctx, caller)
		require.ErrorIs(t, err, ErrMetadataStorage, "Decrypter as %q", caller.TenantID)
		require.ErrorIs(t, b.RotateKey(ctx, caller), ErrMetadataStorage, "RotateKey as %q", caller.TenantID)
		require.ErrorIs(t, b.Delete(caller), ErrMetadataStorage, "Delete as %q", caller.TenantID)
		require.ErrorIs(t, b.DeleteKey(ctx, caller), ErrMetadataStorage, "DeleteKey as %q", caller.TenantID)
	}

	_, err = b.GetKey(ctx, owner)
	require.NoError(t, err, "the refused deletes left the owner's record")
	signer, err := b.Signer(ctx, owner)
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	require.NoError(t, b.DeleteKey(ctx, owner))
	_, err = b.GetKey(ctx, owner)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// TestTenantCheck_RecordlessKey checks that a key with no metadata record
// (one created out of band) is the system tenant's: a tenant's lookups get
// ErrKeyNotFound and its delete destroys nothing.
func TestTenantCheck_RecordlessKey(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	_, err := newAdoptBackend(t, client).GenerateRSA(ctx, tenantAttrs("out-of-band", ""))
	require.NoError(t, err)
	b := newAdoptBackend(t, client) // no record for out-of-band

	tenant := tenantAttrs("out-of-band", "tenant-a")
	_, err = b.Signer(ctx, tenant)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	_, err = b.Get(tenant, backend.FSEXT_PUBLIC_PEM)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.ErrorIs(t, b.RotateKey(ctx, tenant), backend.ErrKeyNotFound)
	require.NoError(t, b.DeleteKey(ctx, tenant))
	require.NoError(t, b.Delete(tenant))

	_, err = b.Signer(ctx, tenantAttrs("out-of-band", ""))
	require.NoError(t, err, "the tenant's delete must leave the system tenant's key")
}

// TestTenantCheck_LegacyTenantKeys checks that a record with no tenant_id
// resolves for the tenant Config.LegacyTenantKeys assigns its CN to, and
// for no other.
func TestTenantCheck_LegacyTenantKeys(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, newAdoptKMS())
	_, err := b.GenerateRSA(ctx, tenantAttrs("legacy-key", ""))
	require.NoError(t, err)
	b.config.LegacyTenantKeys = map[string]string{"legacy-key": "tenant-a"}

	_, err = b.Signer(ctx, tenantAttrs("legacy-key", "tenant-a"))
	require.NoError(t, err)
	_, err = b.Signer(ctx, tenantAttrs("legacy-key", "tenant-b"))
	require.ErrorIs(t, err, ErrMetadataStorage)
	_, err = b.Signer(ctx, tenantAttrs("legacy-key", ""))
	require.NoError(t, err)
}

// TestTenantCheck_ImportIntoRecordlessKey checks that ImportKey into a key
// with no metadata record is refused to a tenant with
// ErrUnrecordedKeyImport, and into another tenant's key with
// ErrMetadataStorage, while the system tenant and the owner get past the
// check.
func TestTenantCheck_ImportIntoRecordlessKey(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, newAdoptKMS())
	wrapped := &backend.WrappedKeyMaterial{
		WrappedKey:  []byte("wrapped"),
		ImportToken: []byte("projects/p/locations/l/keyRings/r/importJobs/j"),
		Algorithm:   backend.WrappingAlgorithm("unsupported"),
	}

	err := b.ImportKey(ctx, tenantAttrs("import-target", "tenant-a"), wrapped)
	require.ErrorIs(t, err, ErrUnrecordedKeyImport)

	err = b.ImportKey(ctx, tenantAttrs("import-target", ""), wrapped)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrUnrecordedKeyImport), "system tenant refused: %v", err)

	owned := tenantAttrs("owned-target", "tenant-a")
	_, err = b.GenerateRSA(ctx, owned)
	require.NoError(t, err)
	err = b.ImportKey(ctx, tenantAttrs("owned-target", "tenant-b"), wrapped)
	require.ErrorIs(t, err, ErrMetadataStorage)
	err = b.ImportKey(ctx, owned, wrapped)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrUnrecordedKeyImport) || errors.Is(err, ErrMetadataStorage), "owner refused: %v", err)
}

// TestTenantCheck_InvalidTenantRefused checks that a tenant ID storage
// refuses is refused before any lookup.
func TestTenantCheck_InvalidTenantRefused(t *testing.T) {
	b := newAdoptBackend(t, newAdoptKMS())
	_, err := b.Signer(context.Background(), tenantAttrs("k", "../evil"))
	require.ErrorIs(t, err, backend.ErrInvalidAttributes)
	var invalid *storage.ErrInvalidTenantID
	require.ErrorAs(t, err, &invalid)
}
