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
	"crypto/x509"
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

	snap, err := store.platformRootSnapshot(ctx)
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

	snap, err := store.platformRootSnapshot(ctx)
	require.NoError(t, err)
	require.Contains(t, snap.Quarantined, Fingerprint(held))

	err = store.Delete(ctx, Fingerprint(held))
	require.ErrorIs(t, err, errRootListManaged)

	snap, err = store.platformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(held), "the refused removal lifted the quarantine")
	certs, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(certs), Fingerprint(held))
}

// A quarantine withdraws a root from every purpose, so removing a
// quarantined root a list of another purpose carries is refused too: its
// tombstone would not withdraw a list-carried root, and the image-signer
// list's grant would come back.
func TestDelete_QuarantinedRootAnImageSignerListCarriesIsRefused(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	held := generateTestCert(t, "Quarantined Image Root")
	require.NoError(t, store.Add(ctx, held, purposeOpts(PurposeSynced)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, held))
	require.NoError(t, err)
	images, err := store.CertificatesByPurpose(PurposeImageSigner)
	require.NoError(t, err)
	require.NotContains(t, fingerprints(images), Fingerprint(held), "the quarantine did not withdraw the list-carried root")

	err = store.Delete(ctx, Fingerprint(held))
	require.ErrorIs(t, err, errRootListManaged)

	images, err = store.CertificatesByPurpose(PurposeImageSigner)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(images), Fingerprint(held), "the refused removal gave the image-signer list's grant back")
	byPurpose, err := store.GetByPurpose(ctx, PurposeImageSigner)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(byPurpose), Fingerprint(held))
	quarantined, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(quarantined), Fingerprint(held), "the refused removal lifted the quarantine")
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
	snap, err := store.platformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Removed, Fingerprint(held))
}

// A quarantine is never refused: a root a held tpm-manufacturer list
// carries and one a held image-signer list carries are both quarantined,
// also while a quarantine list is held, and then anchor nothing for any
// reader of any purpose.
func TestSetPurpose_QuarantineOfAListCarriedRootSucceedsAndAnchorsNothing(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	akRoot := generateTestCert(t, "Compromised AK Root")
	signer := generateTestCert(t, "Compromised Image Signer")
	keptAK := generateTestCert(t, "Kept AK Root")
	keptSigner := generateTestCert(t, "Kept Image Signer")
	other := generateTestCert(t, "Quarantine Listed Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, akRoot, keptAK))
	require.NoError(t, err)
	_, err = store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, signer, keptSigner))
	require.NoError(t, err)
	holdQuarantineList(t, store, other)

	meta, err := store.SetPurpose(ctx, Fingerprint(akRoot), PurposeSynced)
	require.NoError(t, err, "the quarantine of a root a tpm-manufacturer list carries was refused")
	assert.Equal(t, PurposeSynced, meta.Purpose)
	meta, err = store.SetPurpose(ctx, Fingerprint(signer), PurposeSynced)
	require.NoError(t, err, "the quarantine of a root an image-signer list carries was refused")
	assert.Equal(t, PurposeSynced, meta.Purpose)

	tpm, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(keptAK)}, fingerprints(tpm))
	images, err := store.CertificatesByPurpose(PurposeImageSigner)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(keptSigner)}, fingerprints(images))
	snap, err := store.platformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(akRoot))
	quarantined, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Subset(t, fingerprints(quarantined), []string{Fingerprint(akRoot), Fingerprint(signer), Fingerprint(other)})
}

// A root no list carries, imported straight into quarantine, is not
// refused because a quarantine list is held. A root a list carries is
// present to an import, whatever its purpose: it is quarantined by the
// reclassification (SetPurpose), never by an import.
func TestAdd_QuarantineIsNotRefusedBesideHeldLists(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	signer := generateTestCert(t, "Compromised Image Signer")
	fresh := generateTestCert(t, "Compromised Unlisted Root")
	other := generateTestCert(t, "Quarantine Listed Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, signer))
	require.NoError(t, err)
	holdQuarantineList(t, store, other)

	require.ErrorIs(t, store.Add(ctx, signer, purposeOpts(PurposeSynced)), ErrCertificateExists)
	_, err = store.SetPurpose(ctx, Fingerprint(signer), PurposeSynced)
	require.NoError(t, err)
	require.NoError(t, store.Add(ctx, fresh, purposeOpts(PurposeSynced)))

	images, err := store.Anchors(ctx, PurposeImageSigner)
	require.NoError(t, err)
	assert.Empty(t, images)
	quarantined, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Subset(t, fingerprints(quarantined), []string{Fingerprint(signer), Fingerprint(fresh), Fingerprint(other)})
}

// holdQuarantineList stores a held quarantine list carrying roots.
func holdQuarantineList(t *testing.T, store *DAOStore, roots ...*x509.Certificate) {
	t.Helper()
	list := &TrustRootListEntity{Purpose: string(PurposeSynced), Sequence: 1}
	for _, root := range roots {
		list.Roots = append(list.Roots, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})))
	}
	list.SetEntityID(store.rootListID(PurposeSynced))
	saved, err := store.lists.SaveIfAbsent(context.Background(), list)
	require.NoError(t, err)
	require.True(t, saved)
}
