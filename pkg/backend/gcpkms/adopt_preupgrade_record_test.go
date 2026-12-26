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
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// TestAdoptKey_FinishesAMigrationOverThePreUpgradeRecord: a CryptoKey whose
// labels already name the requesting tenant, with the unbound pre-upgrade
// record still at its CN, is an adoption stopped between the label write and
// the record write. The owner's retry finishes it; another tenant is refused
// (go-xkms#3292).
func TestAdoptKey_FinishesAMigrationOverThePreUpgradeRecord(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	b := newAdoptBackend(t, client)
	cn := "legacy-labelled"
	plantExternalKey(client, cn)
	key, err := client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{Name: b.cryptoKeyName(cn)})
	require.NoError(t, err)
	key.Labels = ownerLabels(key.Labels, "tenant-a")
	client.PutCryptoKey(key)
	require.NoError(t, storage.SaveKey(ctx, b.config.KeyStorage, cn, []byte(`{"cn":"legacy-labelled","key_name":"`+key.Name+`"}`)))

	other := adoptRSAAttrs(cn)
	other.TenantID = "tenant-b"
	require.ErrorIs(t, b.AdoptKey(ctx, other, nil), ErrKeyTenantMismatch)

	attrs := adoptRSAAttrs(cn)
	attrs.TenantID = "tenant-a"
	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	record, found, err := b.readKeyRecord(ctx, cn)
	require.NoError(t, err)
	require.True(t, found)
	require.Equal(t, "tenant-a", record[tenantIDField])

	// The migration is finished: a second adoption is refused.
	require.ErrorIs(t, b.AdoptKey(ctx, attrs, nil), ErrKeyTenantMismatch)
}
