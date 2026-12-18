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

package truststore

import (
	"context"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A tpm-manufacturer list that carries a root the operator holds in
// quarantine (a PurposeSynced record or the quarantine list's root) never
// puts it back in use: the root stays quarantined for the attestation-key
// judgement until the operator lifts the quarantine.
func TestPlatformRootSnapshot_TPMListNeverLiftsAQuarantine(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	held := generateTestCert(t, "Quarantined AK Root")
	require.NoError(t, store.Add(ctx, held, purposeOpts(PurposeSynced)))
	listed := generateTestCert(t, "Quarantine Listed AK Root")
	quarantine := &TrustRootListEntity{Purpose: string(PurposeSynced), Sequence: 1, Roots: []string{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: listed.Raw}))}}
	quarantine.SetEntityID(store.rootListID(PurposeSynced))
	saved, err := store.lists.SaveIfAbsent(ctx, quarantine)
	require.NoError(t, err)
	require.True(t, saved)
	_, err = store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, held, listed))
	require.NoError(t, err)

	snap, err := store.PlatformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(held), "a tpm-manufacturer list lifted a record's quarantine")
	assert.Contains(t, snap.Quarantined, Fingerprint(listed), "a tpm-manufacturer list lifted the quarantine list's root")
	certs, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(certs), Fingerprint(held))
	assert.Contains(t, fingerprints(certs), Fingerprint(listed))
}


// Removing a quarantined root that a tpm-manufacturer list carries would
// leave a tombstone the list's grant outweighs, lifting the quarantine: the
// removal is refused and the root stays quarantined.
func TestDelete_QuarantinedRootTheTPMListCarriesIsRefused(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	held := generateTestCert(t, "Quarantined AK Root")
	require.NoError(t, store.Add(ctx, held, purposeOpts(PurposeSynced)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, held))
	require.NoError(t, err)

	snap, err := store.PlatformRootSnapshot(ctx)
	require.NoError(t, err)
	require.Contains(t, snap.Quarantined, Fingerprint(held))

	err = store.Delete(ctx, Fingerprint(held))
	require.ErrorIs(t, err, ErrRootListManaged)

	snap, err = store.PlatformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(held), "the refused removal lifted the quarantine")
	certs, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(certs), Fingerprint(held))
}

// A quarantined root no tpm-manufacturer list carries is removed as before:
// its tombstone withdraws it.
func TestDelete_QuarantinedRootNoTPMListCarriesIsRemoved(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	held := generateTestCert(t, "Quarantined AK Root")
	other := generateTestCert(t, "Listed AK Root")
	require.NoError(t, store.Add(ctx, held, purposeOpts(PurposeSynced)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, other))
	require.NoError(t, err)

	require.NoError(t, store.Delete(ctx, Fingerprint(held)))
	snap, err := store.PlatformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Removed, Fingerprint(held))
}
