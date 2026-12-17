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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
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
// refused to tenant-b on get, sign, decrypt, rotate and delete with
// ErrMetadataStorage (the AWS KMS backend's error), and that the key is
// still there for tenant-a afterwards (go-xkms#3322).
func TestTenantCheck_OtherTenantRefused(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, NewMockKeyVaultClient())
	owner := tenantAttrs("shared-name", "tenant-a")
	_, err := b.GenerateKey(ctx, owner)
	require.NoError(t, err)

	other := tenantAttrs("shared-name", "tenant-b")
	system := tenantAttrs("shared-name", "")
	digest := sha256.Sum256([]byte("payload"))

	for _, caller := range []*types.KeyAttributes{other, system} {
		_, err = b.GetKey(ctx, caller)
		require.ErrorIs(t, err, ErrMetadataStorage, "GetKey as %q", caller.TenantID)
		_, err = b.Get(caller, backend.FSEXT_PUBLIC_PEM)
		require.ErrorIs(t, err, ErrMetadataStorage, "Get public as %q", caller.TenantID)
		_, err = b.Get(caller, backend.FSEXT_PRIVATE_BLOB)
		require.ErrorIs(t, err, ErrMetadataStorage, "Get blob as %q", caller.TenantID)
		_, err = b.Signer(ctx, caller)
		require.ErrorIs(t, err, ErrMetadataStorage, "Signer as %q", caller.TenantID)
		_, err = b.Sign(caller, digest[:])
		require.ErrorIs(t, err, ErrMetadataStorage, "Sign as %q", caller.TenantID)
		_, err = b.Decrypter(ctx, caller)
		require.ErrorIs(t, err, ErrMetadataStorage, "Decrypter as %q", caller.TenantID)
		require.ErrorIs(t, b.RotateKey(ctx, caller), ErrMetadataStorage, "RotateKey as %q", caller.TenantID)
		require.ErrorIs(t, b.DeleteKey(ctx, caller), ErrMetadataStorage, "DeleteKey as %q", caller.TenantID)
	}

	_, err = b.GetKey(ctx, owner)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, owner)
	require.NoError(t, err)
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	keys, err := b.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	require.Equal(t, "tenant-a", keys[0].TenantID)

	require.NoError(t, b.DeleteKey(ctx, owner))
	_, err = b.GetKey(ctx, owner)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// TestTenantCheck_SystemKeyNotReachedByTenant checks that a tenant never
// reaches a key the system tenant created: its lookups fail and its delete
// leaves the key in place.
func TestTenantCheck_SystemKeyNotReachedByTenant(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, NewMockKeyVaultClient())
	system := tenantAttrs("operator-ca", "")
	_, err := b.GenerateKey(ctx, system)
	require.NoError(t, err)

	tenant := tenantAttrs("operator-ca", "tenant-a")
	_, err = b.GetKey(ctx, tenant)
	require.ErrorIs(t, err, ErrMetadataStorage)
	_, err = b.Signer(ctx, tenant)
	require.ErrorIs(t, err, ErrMetadataStorage)
	require.ErrorIs(t, b.DeleteKey(ctx, tenant), ErrMetadataStorage)

	_, err = b.GetKey(ctx, system)
	require.NoError(t, err)
}

// TestTenantCheck_RecordlessKey checks that a key with no metadata record
// (one created out of band) is the system tenant's: a tenant's signer and
// rotate get ErrKeyNotFound and its delete removes nothing.
func TestTenantCheck_RecordlessKey(t *testing.T) {
	ctx := context.Background()
	client := NewMockKeyVaultClient()
	_, err := newAdoptBackend(t, client).GenerateKey(ctx, tenantAttrs("out-of-band", ""))
	require.NoError(t, err)
	b := newAdoptBackend(t, client) // no record for out-of-band

	tenant := tenantAttrs("out-of-band", "tenant-a")
	_, err = b.Signer(ctx, tenant)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.ErrorIs(t, b.RotateKey(ctx, tenant), backend.ErrKeyNotFound)
	_, err = b.Get(tenant, backend.FSEXT_PUBLIC_PEM)
	require.ErrorIs(t, err, backend.ErrKeyNotFound)
	require.NoError(t, b.DeleteKey(ctx, tenant))

	_, err = b.Signer(ctx, tenantAttrs("out-of-band", ""))
	require.NoError(t, err, "the tenant's delete must leave the system tenant's key")
}

// TestTenantCheck_LegacyTenantKeys checks that a record with no tenant_id
// resolves for the tenant Config.LegacyTenantKeys assigns its CN to, and
// for no other.
func TestTenantCheck_LegacyTenantKeys(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, NewMockKeyVaultClient())
	_, err := b.GenerateKey(ctx, tenantAttrs("legacy-key", ""))
	require.NoError(t, err)
	b.config.LegacyTenantKeys = map[string]string{"legacy-key": "tenant-a"}

	_, err = b.GetKey(ctx, tenantAttrs("legacy-key", "tenant-a"))
	require.NoError(t, err)
	_, err = b.GetKey(ctx, tenantAttrs("legacy-key", "tenant-b"))
	require.ErrorIs(t, err, ErrMetadataStorage)
	_, err = b.GetKey(ctx, tenantAttrs("legacy-key", ""))
	require.NoError(t, err)
}

// TestTenantCheck_ImportIntoRecordlessKey checks that ImportKey into a key
// with no metadata record is refused to a tenant with
// ErrUnrecordedKeyImport, and into another tenant's key with
// ErrMetadataStorage, while the system tenant gets past the check (and
// fails later, on the made-up import token).
func TestTenantCheck_ImportIntoRecordlessKey(t *testing.T) {
	ctx := context.Background()
	b := newAdoptBackend(t, NewMockKeyVaultClient())
	wrapped := &backend.WrappedKeyMaterial{
		WrappedKey:  []byte("wrapped"),
		ImportToken: []byte("token"),
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
	}

	err := b.ImportKey(ctx, tenantAttrs("import-target", "tenant-a"), wrapped)
	require.ErrorIs(t, err, ErrUnrecordedKeyImport)

	err = b.ImportKey(ctx, tenantAttrs("import-target", ""), wrapped)
	require.Error(t, err)
	require.False(t, errors.Is(err, ErrUnrecordedKeyImport), "system tenant refused: %v", err)

	owned := tenantAttrs("owned-target", "tenant-a")
	owned.KeyAlgorithm = x509.RSA
	_, err = b.GenerateKey(ctx, owned)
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
	b := newAdoptBackend(t, NewMockKeyVaultClient())
	_, err := b.GetKey(context.Background(), tenantAttrs("k", "../evil"))
	require.ErrorIs(t, err, backend.ErrInvalidAttributes)
	var invalid *storage.ErrInvalidTenantID
	require.ErrorAs(t, err, &invalid)
}
