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

package pkcs8

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyScopes are the tenants and partitions a key can be held under.
var keyScopes = []struct {
	name, tenant string
	partition    types.Partition
}{
	{"no scope", "", ""},
	{"tenant", "tenant-a", ""},
	{"partition", "", "listeners"},
	{"tenant and partition", "tenant-a", "listeners"},
}

// TestListKeys_NameWithColons proves a protected key whose name holds colons is
// listed under its whole name, whatever scope it is held under, and that what
// the listing says opens it.
func TestListKeys_NameWithColons(t *testing.T) {
	ctx := context.Background()
	for _, scope := range keyScopes {
		for _, name := range []string{"::1", "listeners:tenant-a", "acme.example.test"} {
			t.Run(scope.name+"/"+name, func(t *testing.T) {
				t.Parallel()
				be, _ := createTestBackend(t)
				defer func() { _ = be.Close() }()
				password, err := types.NewPasswordFromString("listener-key-s3cret")
				require.NoError(t, err)
				attrs := createECDSAAttrs(name, "P-256")
				attrs.TenantID, attrs.Partition, attrs.Password = scope.tenant, scope.partition, password
				_, err = be.GenerateKey(ctx, attrs)
				require.NoError(t, err)

				keys, err := be.ListKeys(ctx)
				require.NoError(t, err)
				require.Len(t, keys, 1)
				listed := keys[0]
				assert.Equal(t, name, listed.CN)
				assert.Equal(t, scope.tenant, listed.TenantID)
				assert.Equal(t, scope.partition, listed.Partition)
				assert.Equal(t, attrs.KeyType, listed.KeyType)
				assert.Equal(t, attrs.StoreType, listed.StoreType)
				assert.Equal(t, attrs.ID(), listed.ID())
				listed.Password = password
				_, err = be.GetKey(ctx, listed)
				require.NoError(t, err)
			})
		}
	}
}

// TestListKeys_NameWithColonsWithoutRecord proves a key without a record is
// listed as its identifier alone reads.
func TestListKeys_NameWithColonsWithoutRecord(t *testing.T) {
	ctx := context.Background()
	be, store := createTestBackend(t)
	defer func() { _ = be.Close() }()
	attrs := createECDSAAttrs("::1", "P-256")
	_, err := be.GenerateKey(ctx, attrs)
	require.NoError(t, err)
	require.NoError(t, store.Delete(ctx, metadataPath(attrs.ID())))

	keys, err := be.ListKeys(ctx)
	require.NoError(t, err)
	require.Len(t, keys, 1)
	want := parseStorageKeyID(attrs.ID())
	assert.Equal(t, want.CN, keys[0].CN)
	assert.Equal(t, want.TenantID, keys[0].TenantID)
	assert.Equal(t, types.Partition(want.Partition), keys[0].Partition)
}

// TestParseScopedStorageKeyID proves an identifier is split after the scope it
// is known to carry, and refused when it carries another one.
func TestParseScopedStorageKeyID(t *testing.T) {
	for _, scope := range keyScopes {
		attrs := createECDSAAttrs("fe80::1", "P-256")
		attrs.TenantID, attrs.Partition = scope.tenant, scope.partition
		got, ok := parseScopedStorageKeyID(attrs.ID(), scope.tenant, string(scope.partition))
		require.True(t, ok, scope.name)
		assert.Equal(t, storageKeyID{
			TenantID: scope.tenant, Partition: string(scope.partition),
			StoreType: string(attrs.StoreType), KeyType: "tls", CN: "fe80::1", Algorithm: "ecdsa",
		}, got, scope.name)
	}
	for _, id := range []string{"tenant-b:software:tls:::1:ecdsa", "tenant-a:software:tls", ""} {
		_, ok := parseScopedStorageKeyID(id, "tenant-a", "")
		assert.False(t, ok, id)
	}
}
