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
	"crypto/x509"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func tagValue(tags map[string]*string, k string) string {
	if v := tags[k]; v != nil {
		return *v
	}
	return ""
}

// The mock keeps tags per key version, as Key Vault does: a rotation leaves
// the earlier version's tags as they were, the new version starts with none,
// and UpdateKey writes only the version it names (go-xkms#3292 review
// round 7).
func TestMockKeyVault_TagsBelongToVersion(t *testing.T) {
	ctx := context.Background()
	m := NewMockKeyVaultClient()
	kty := azkeys.KeyTypeEC
	a := "a"
	_, err := m.CreateKey(ctx, "k", azkeys.CreateKeyParameters{Kty: &kty, Tags: map[string]*string{"t": &a}}, nil)
	require.NoError(t, err)

	_, err = m.RotateKey(ctx, "k", nil)
	require.NoError(t, err)

	v1, err := m.GetKey(ctx, "k", "1", nil)
	require.NoError(t, err)
	require.Equal(t, "a", tagValue(v1.Tags, "t"), "rotation changed the earlier version's tags")
	latest, err := m.GetKey(ctx, "k", "", nil)
	require.NoError(t, err)
	require.Empty(t, latest.Tags, "the new version carried the earlier version's tags")

	b := "b"
	_, err = m.UpdateKey(ctx, "k", "2", azkeys.UpdateKeyParameters{Tags: map[string]*string{"t": &b}}, nil)
	require.NoError(t, err)
	v1, err = m.GetKey(ctx, "k", "1", nil)
	require.NoError(t, err)
	require.Equal(t, "a", tagValue(v1.Tags, "t"), "tagging version 2 changed version 1")

	c := "c"
	_, err = m.UpdateKey(ctx, "k", "1", azkeys.UpdateKeyParameters{Tags: map[string]*string{"t": &c}}, nil)
	require.NoError(t, err)
	latest, err = m.GetKey(ctx, "k", "", nil)
	require.NoError(t, err)
	require.Equal(t, "b", tagValue(latest.Tags, "t"), "tagging version 1 changed the current version")
	v2, err := m.GetKey(ctx, "k", "2", nil)
	require.NoError(t, err)
	require.Equal(t, "b", tagValue(v2.Tags, "t"))

	_, err = m.UpdateKey(ctx, "k", "9", azkeys.UpdateKeyParameters{Tags: map[string]*string{"t": &c}}, nil)
	require.Error(t, err, "a missing version must not be tagged")
}

// RotateKey writes the owner tags on the exact new version and leaves the
// earlier version's owner tags in place: each version's ownership is checked
// on its own, before and after the rotation.
func TestRotateKey_OwnerTagsPerVersion(t *testing.T) {
	ctx := context.Background()
	b, mockClient := testBackend(t)
	attrs := &types.KeyAttributes{
		CN:           "rotate-owner-per-version",
		TenantID:     "tenant-a",
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_AZUREKV,
		KeyAlgorithm: x509.ECDSA,
	}
	_, err := b.CreateKey(attrs)
	require.NoError(t, err)
	name := vaultName(attrs)

	before, err := mockClient.GetKey(ctx, name, "", nil)
	require.NoError(t, err)
	oldVersion, err := parseKeyVersion(*before.Key.KID)
	require.NoError(t, err)
	require.NoError(t, checkOwnerTags("key", name, before.Tags, attrs), "the created version must carry the owner tags")

	require.NoError(t, b.RotateKey(ctx, attrs))

	after, err := mockClient.GetKey(ctx, name, "", nil)
	require.NoError(t, err)
	newVersion, err := parseKeyVersion(*after.Key.KID)
	require.NoError(t, err)
	require.NotEqual(t, oldVersion, newVersion)
	require.NoError(t, checkOwnerTags("key", name, after.Tags, attrs), "the new version must carry the owner tags")

	old, err := mockClient.GetKey(ctx, name, oldVersion, nil)
	require.NoError(t, err)
	require.NoError(t, checkOwnerTags("key", name, old.Tags, attrs), "the earlier version lost its owner tags")

	other := *attrs
	other.TenantID = "tenant-b"
	require.Error(t, checkOwnerTags("key", name, after.Tags, &other), "the new version must not pass another tenant's owner check")
}
