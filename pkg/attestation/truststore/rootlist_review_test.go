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

package truststore

import (
	"context"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A stored quarantine list that does not account for the roots quarantined
// one by one (a record written by an older build, or one whose withdrawals
// were lost) never lifts those quarantines: a root held as PurposeSynced
// stays withdrawn, and the quarantine read names its certificate.
func TestPlatformRootSnapshot_StoredQuarantineListKeepsRecordQuarantines(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	held := generateTestCert(t, "Held In Quarantine")
	require.NoError(t, store.Add(ctx, held, purposeOpts(PurposeSynced)))

	invalid := &TrustRootListEntity{Purpose: string(PurposeSynced)}
	invalid.SetEntityID(store.rootListID(PurposeSynced))
	saved, err := store.lists.SaveIfAbsent(ctx, invalid)
	require.NoError(t, err)
	require.True(t, saved)

	snap, err := store.PlatformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(held), "the stored list lifted a record's quarantine")
	certs, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(certs), Fingerprint(held))
}

// Lists of a purpose the attestation-key judgement does not read neither
// fail the read nor appear in its basis, however often they change while
// the withdrawals are read.
func TestPlatformRootSnapshot_UnrelatedListsNeitherFailNorReport(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	tpm, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, generateTestCert(t, "TPM Root")))
	require.NoError(t, err)

	signer := auth.authority(PurposeImageSigner)
	sequence := uint64(0)
	store.snapshotRead = func() {
		sequence++
		_, applyErr := other.ApplyRootList(ctx, signer, auth.signedList(t, PurposeImageSigner, sequence, generateTestCert(t, "Image Signer")))
		require.NoError(t, applyErr)
	}
	snap, err := store.PlatformRootSnapshot(ctx)
	store.snapshotRead = nil
	require.NoError(t, err, "an image-signer list failed the attestation-key read")
	assert.Equal(t, []RootListPosition{tpm}, snap.Positions)
	_, err = store.RemovedFingerprints()
	require.NoError(t, err)
}

// The served trust-root read runs under the appraisal's context: a
// cancelled appraisal stops reading the store.
func TestPlatformRootSnapshot_HonoursTheCallersContext(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := store.PlatformRootSnapshot(ctx)
	require.ErrorIs(t, err, context.Canceled)
}

// A root held throughout is found by Get while a list takes it over from
// its record between Get's reads of the lists and of the record.
func TestGet_RootHeldThroughAListTakeoverIsFound(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Held Root")
	fingerprint := Fingerprint(root)
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))

	store.snapshotRead = func() {
		store.snapshotRead = nil
		_, err := other.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
		require.NoError(t, err)
		record, err := other.dao.Get(ctx, other.computeID(fingerprint))
		require.NoError(t, err)
		record.Removed, record.Purpose, record.PEM = true, "", ""
		require.NoError(t, other.dao.Save(ctx, record))
	}
	_, meta, err := store.Get(ctx, fingerprint)
	require.NoError(t, err, "a root held throughout was reported missing")
	assert.Equal(t, SourceRootList, meta.Source)
}

// A replacement whose compare-and-swap loses to a list written after its
// read reads the list again and is judged against the winner: it is refused
// as stale, and the winner's position, roots and withdrawals stay held.
func TestApplyRootList_LostCompareAndSwapIsJudgedAgainstTheWinner(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	first := generateTestCert(t, "First")
	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, first))
	require.NoError(t, err)

	theirs := generateTestCert(t, "Theirs")
	reads := 0
	store.listRead = func() {
		reads++
		if reads > 1 {
			return
		}
		// The winner writes the held list's record directly, as a writer
		// whose guard has passed would: only the compare-and-swap stands
		// between it and the replacement.
		current, readErr := other.rootList(ctx, PurposeTPMManufacturer)
		require.NoError(t, readErr)
		next := *current
		next.Sequence = 2
		next.Digest = "winner"
		next.Roots = []string{string(pem.EncodeToMemory(&pem.Block{Type: pemBlockType, Bytes: theirs.Raw}))}
		next.Withdrawn = []string{Fingerprint(first)}
		swapped, swapErr := other.lists.CompareAndSwap(ctx, current, &next)
		require.NoError(t, swapErr)
		require.True(t, swapped)
	}
	_, err = store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 2, generateTestCert(t, "Mine")))
	store.listRead = nil
	require.ErrorIs(t, err, ErrRootListStale)
	require.Equal(t, 2, reads, "the lost compare-and-swap was not read again")

	held, ok, err := store.rootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(2), held.Sequence)
	assert.Equal(t, "winner", held.Digest)
	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(theirs)}, fingerprints(anchors))
	snap, err := store.PlatformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(first)}, snap.Removed)
}
