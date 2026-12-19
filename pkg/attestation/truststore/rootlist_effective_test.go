// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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
	"sort"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// newSharedTrustStores returns two stores over one database, as two
// processes serving the same trust-root database see it.
func newSharedTrustStores(t *testing.T) (*DAOStore, *DAOStore) {
	t.Helper()
	backend := storage.NewMemory()
	t.Cleanup(func() { backend.Close() })
	kvStore, err := kvadapter.New(backend)
	require.NoError(t, err)
	factory := dao.NewStoreFactory(kvStore)
	first, err := NewDAOStore(factory)
	require.NoError(t, err)
	second, err := NewDAOStore(factory)
	require.NoError(t, err)
	t.Cleanup(func() {
		first.Close()
		second.Close()
	})
	return first, second
}

// A list replaces the roots of its own purpose only: a root held one by one
// as user-ca and also carried by the TPM list keeps both grants. Its
// quarantine and its removal by fingerprint are refused (docs/SPEC.md
// trust-root-list-sync): the fingerprint names the root the effective set
// lists with the TPM list's purpose, so a removal that tombstoned the
// user-ca record would report the root removed while the TPM list keeps
// granting it.
func TestRootList_ListCarriedRootRemovalRefusedBesideAnIndividualGrant(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	both := generateTestCert(t, "In both stores")
	require.NoError(t, store.Add(ctx, both, purposeOpts(PurposeUserCA)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, both))
	require.NoError(t, err)

	_, err = store.SetPurpose(ctx, Fingerprint(both), PurposeSynced)
	require.ErrorIs(t, err, errRootListManaged, "quarantine of a root the TPM list carries")
	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, snap.Quarantined, Fingerprint(both), "the TPM list still carries it")
	require.ErrorIs(t, store.Delete(ctx, Fingerprint(both)), errRootListManaged, "removal of a root the TPM list carries")

	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(both)}, fingerprints(anchors))
	userCA, err := store.GetByPurpose(ctx, PurposeUserCA)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(both)}, fingerprints(userCA), "the refused removal left the user-ca grant")
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.NotContains(t, removed, Fingerprint(both))
	snap, err = store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, snap.Removed, Fingerprint(both))
	_, _, err = store.Get(ctx, Fingerprint(both))
	require.NoError(t, err, "the refused removal left the root")
}


// A list of one purpose speaks for that purpose only (docs/SPEC.md
// trust-root-list-sync): an image-signer list that carries a TPM root
// imported one by one leaves the operator free to quarantine and remove
// the TPM grant, and the image-signer list keeps granting image signing.
func TestRootList_OtherPurposeListLeavesIndependentGrantWithdrawable(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	quarantined := generateTestCert(t, "TPM Root To Quarantine")
	removed := generateTestCert(t, "TPM Root To Remove")
	require.NoError(t, store.Add(ctx, quarantined, purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, store.Add(ctx, removed, purposeOpts(PurposeTPMManufacturer)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, quarantined, removed))
	require.NoError(t, err)

	_, err = store.SetPurpose(ctx, Fingerprint(quarantined), PurposeSynced)
	require.NoError(t, err, "an image-signer list blocked the quarantine of a TPM grant")
	require.NoError(t, store.Delete(ctx, Fingerprint(removed)), "an image-signer list blocked the removal of a TPM grant")

	snap, err := store.platformRootSnapshot(ctx)
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(quarantined))
	tpm, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(tpm), Fingerprint(quarantined))
	assert.NotContains(t, fingerprints(tpm), Fingerprint(removed))
	images, err := store.Anchors(ctx, PurposeImageSigner)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{Fingerprint(quarantined), Fingerprint(removed)}, fingerprints(images), "the image-signer list's grant changed")
}

// An attestation-key appraisal judges by the PurposeTPMManufacturer
// list alone: that list dropping a root withdraws it even while an
// image-signer list carries the root, and an image-signer list dropping a
// root withdraws nothing while the TPM list carries it (docs/SPEC.md
// trust-root-list-sync: an authority's list speaks for one purpose). The
// snapshot judges by the TPM list; RemovedFingerprints reports either list's
// withdrawal.
func TestPlatformRootSnapshot_ListWithdrawalKeepsItsPurpose(t *testing.T) {
	for _, tc := range []struct {
		drops, keeps CertPurpose
		withdrawn    bool
	}{
		{drops: PurposeTPMManufacturer, keeps: PurposeImageSigner, withdrawn: true},
		{drops: PurposeImageSigner, keeps: PurposeTPMManufacturer, withdrawn: false},
	} {
		t.Run(string(tc.drops), func(t *testing.T) {
			store := newTestDAOTrustStore(t)
			ctx := context.Background()
			auth := newTestListAuthority(t, "authority")
			shared := generateTestCert(t, "Shared root")
			_, err := store.ApplyRootList(ctx, auth.authority(tc.keeps), auth.signedList(t, tc.keeps, 1, shared))
			require.NoError(t, err)
			_, err = store.ApplyRootList(ctx, auth.authority(tc.drops), auth.signedList(t, tc.drops, 1, shared))
			require.NoError(t, err)
			snap, err := store.platformRootSnapshot(context.Background())
			require.NoError(t, err)
			require.NotContains(t, snap.Removed, Fingerprint(shared), "both lists carry the root")

			_, err = store.ApplyRootList(ctx, auth.authority(tc.drops), auth.signedList(t, tc.drops, 2))
			require.NoError(t, err)
			snap, err = store.platformRootSnapshot(context.Background())
			require.NoError(t, err)
			removed, err := store.RemovedFingerprints()
			require.NoError(t, err)
			if tc.withdrawn {
				assert.Contains(t, snap.Removed, Fingerprint(shared), "the image-signer grant cancelled the TPM list's withdrawal")
				assert.Contains(t, removed, Fingerprint(shared))
			} else {
				assert.NotContains(t, snap.Removed, Fingerprint(shared), "the image-signer withdrawal reached the TPM judgement")
				// RemovedFingerprints is store-wide: a caller holding its
				// own copy of an image-signing root learns the image-signer
				// list dropped it, though the TPM list still carries it.
				assert.Contains(t, removed, Fingerprint(shared), "RemovedFingerprints dropped a withdrawal outside the TPM purpose")
			}

			_, err = store.ApplyRootList(ctx, auth.authority(tc.drops), auth.signedList(t, tc.drops, 3, shared))
			require.NoError(t, err)
			snap, err = store.platformRootSnapshot(context.Background())
			require.NoError(t, err)
			assert.NotContains(t, snap.Removed, Fingerprint(shared), "a newer list of the purpose that withdrew the root restores it")
		})
	}
}

// A quarantine or a removal of a root is offset only by the
// PurposeTPMManufacturer list: an image-signer list carrying the same
// certificate leaves it withdrawn.
func TestPlatformRootSnapshot_OtherPurposeListKeepsWithdrawal(t *testing.T) {
	for _, quarantine := range []bool{true, false} {
		t.Run(map[bool]string{true: "quarantine", false: "removal"}[quarantine], func(t *testing.T) {
			store := newTestDAOTrustStore(t)
			ctx := context.Background()
			auth := newTestListAuthority(t, "authority")
			root := generateTestCert(t, "AK root")
			// The quarantine and the removal are made before the list is
			// applied: either is refused for a root a list carries.
			held := PurposeUserCA
			if quarantine {
				held = PurposeSynced
			}
			require.NoError(t, store.Add(ctx, root, purposeOpts(held)))
			if !quarantine {
				require.NoError(t, store.Delete(ctx, Fingerprint(root)))
			}
			_, err := store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, root))
			require.NoError(t, err)
			snap, err := store.platformRootSnapshot(context.Background())
			require.NoError(t, err)
			withdrawn := append(append([]string(nil), snap.Quarantined...), snap.Removed...)
			assert.Contains(t, withdrawn, Fingerprint(root))
		})
	}
}

// A snapshot is judged as of one state of the lists: the removal of an
// individually held root and a TPM list granting it again, both committed
// between the snapshot's list read and its record read, never leave the
// snapshot pairing the older list with the newer tombstone.
func TestPlatformRootSnapshot_ListAndTombstoneBetweenReads(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Tenant-endorsed root")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeUserCA)))
	var once sync.Once
	store.snapshotRead = func() {
		once.Do(func() {
			// The removal comes first: a removal of a root a list carries
			// is refused.
			require.NoError(t, store.Delete(ctx, Fingerprint(root)))
			_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
			require.NoError(t, err)
		})
	}
	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.NotContains(t, snap.Removed, Fingerprint(root), "the snapshot paired the older list with the newer tombstone")
	require.Len(t, snap.Positions, 1)
	assert.Equal(t, uint64(1), snap.Positions[0].Sequence)
}

// A store whose lists change during every read fails the snapshot rather
// than report a state it never held.
func TestPlatformRootSnapshot_ListsChangingEveryRead(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	sequence := uint64(0)
	store.snapshotRead = func() {
		sequence++
		_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, sequence))
		require.NoError(t, err)
	}
	_, err := store.platformRootSnapshot(context.Background())
	require.ErrorIs(t, err, ErrStorageRead)
}

// The compatibility readers (CertificatesByPurpose(PurposeSynced) and
// RemovedFingerprints) judge the stored state by the snapshot's rules: a
// quarantined root is withdrawn by both, whether or not a current TPM list
// grants it.
func TestPlatformRootSnapshot_CompatibilityReadersAgree(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	both := generateTestCert(t, "Quarantined beside a list grant")
	alone := generateTestCert(t, "Quarantined alone")
	removedRoot := generateTestCert(t, "Removed")
	require.NoError(t, store.Add(ctx, both, purposeOpts(PurposeSynced)))
	require.NoError(t, store.Add(ctx, alone, purposeOpts(PurposeSynced)))
	require.NoError(t, store.Add(ctx, removedRoot, purposeOpts(PurposeUserCA)))
	require.NoError(t, store.Delete(ctx, Fingerprint(removedRoot)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, both))
	require.NoError(t, err)

	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	synced, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.ElementsMatch(t, snap.Quarantined, fingerprints(synced))
	assert.ElementsMatch(t, snap.Removed, removed)
	// A list grant never lifts a quarantine the operator holds.
	assert.ElementsMatch(t, []string{Fingerprint(both), Fingerprint(alone)}, snap.Quarantined)
	assert.Equal(t, []string{Fingerprint(removedRoot)}, snap.Removed)
}

// A quarantine record whose certificate no longer parses still names the
// quarantined root by its stored fingerprint: the damage never restores
// trust in a tenant's copy of the root.
func TestPlatformRootSnapshot_DamagedQuarantineRecordStaysQuarantined(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	root := generateTestCert(t, "Quarantined")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeSynced)))
	entity, err := store.dao.Get(ctx, store.computeID(Fingerprint(root)))
	require.NoError(t, err)
	entity.PEM = "-----BEGIN CERTIFICATE-----\nZGFtYWdlZA==\n-----END CERTIFICATE-----\n"
	require.NoError(t, store.dao.Save(ctx, entity))

	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(root))
	// The compatibility reader cannot name it as a certificate, so it fails.
	_, err = store.CertificatesByPurpose(PurposeSynced)
	require.ErrorIs(t, err, ErrStorageRead)
}

// A replacement of a held list one of whose roots no longer parses is
// refused: the damaged root would otherwise drop out of the withdrawals.
func TestApplyRootList_DamagedHeldListIsRefused(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Held")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)
	held, err := store.lists.Get(ctx, store.rootListID(PurposeTPMManufacturer))
	require.NoError(t, err)
	held.Roots[0] = "-----BEGIN CERTIFICATE-----\nZGFtYWdlZA==\n-----END CERTIFICATE-----\n"
	require.NoError(t, store.lists.Save(ctx, held))

	_, err = store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 2))
	require.ErrorIs(t, err, ErrStorageRead)
	position, ok, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, uint64(1), position.Sequence, "the replacement committed")
}

// An import writes against the effective root set: a root into a purpose a
// list replaced is refused rather than reported added and never anchoring,
// and a root a list already holds is held, so it is skipped and keeps its
// purpose.
func TestRootListImport_ActsOnTheEffectiveSet(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	listed := generateTestCert(t, "Listed only")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, listed))
	require.NoError(t, err)

	fresh := generateTestCert(t, "Fresh")
	require.ErrorIs(t, store.Add(ctx, fresh, purposeOpts(PurposeTPMManufacturer)), errRootListManaged)
	require.ErrorIs(t, store.Add(ctx, listed, purposeOpts(PurposeUserCA)), ErrCertificateExists)
	require.ErrorIs(t, store.Add(ctx, listed, nil), ErrCertificateExists, "an automatically classified import")

	userCA, err := store.GetByPurpose(ctx, PurposeUserCA)
	require.NoError(t, err)
	assert.Empty(t, userCA, "the listed root gained a purpose")
	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	require.Len(t, metas, 1)
	assert.Equal(t, PurposeTPMManufacturer, metas[0].Purpose)
}

// Pages read the effective root set List reads: a root a list superseded
// is on no page, a root only a list carries is, and Total counts the same.
func TestDAOStorePage_ReadsTheEffectiveSet(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	require.NoError(t, store.Add(ctx, generateTestCert(t, "Old"), purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, store.Add(ctx, generateTestCert(t, "Kept"), purposeOpts(PurposeUserCA)))
	listed := generateTestCert(t, "Listed")
	listedToo := generateTestCert(t, "Listed too")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, listed, listedToo))
	require.NoError(t, err)

	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	var want, got []string
	for _, meta := range metas {
		want = append(want, meta.Fingerprint)
	}
	ids := make(map[uint64]string)
	for page := 1; ; page++ {
		result, err := store.Page(ctx, qrdbsdk.PageQuery{Page: page, PageSize: 1})
		require.NoError(t, err)
		assert.Equal(t, len(metas), result.Total)
		for _, entity := range result.Entities {
			got = append(got, entity.Fingerprint)
			// Each root, list-carried or not, has its fingerprint-derived ID.
			assert.Equal(t, store.computeID(entity.Fingerprint), entity.EntityID(), entity.Fingerprint)
			ids[entity.EntityID()] = entity.Fingerprint
		}
		if !result.HasMore {
			break
		}
	}
	assert.ElementsMatch(t, want, got)
	assert.Contains(t, got, Fingerprint(listed))
	assert.Contains(t, got, Fingerprint(listedToo))
	assert.Len(t, ids, len(got), "two roots share an entity ID")
}

// Re-importing a root its own list already carries, with the list's
// purpose, is a duplicate: ImportPEM counts it as skipped and goes on with
// the rest of the bundle (docs/trust-roots/api.md), and only a root the
// import would add to the list's purpose is refused.
func TestRootListImport_ListedRootWithItsOwnPurposeIsSkipped(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	listed := generateTestCert(t, "Listed")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, listed))
	require.NoError(t, err)
	require.ErrorIs(t, store.Add(ctx, listed, purposeOpts(PurposeTPMManufacturer)), ErrCertificateExists)

	other := generateTestCert(t, "Other")
	bundle := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: listed.Raw}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Raw})...)
	result, err := store.ImportPEM(ctx, bundle, purposeOpts(PurposeUserCA))
	require.NoError(t, err, "a listed duplicate stopped the bundle")
	assert.Equal(t, 1, result.Skipped)
	assert.Equal(t, 1, result.Added)
	_, meta, err := store.Get(ctx, Fingerprint(other))
	require.NoError(t, err)
	assert.Equal(t, PurposeUserCA, meta.Purpose)

	_, err = store.ImportPEM(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: listed.Raw}), purposeOpts(PurposeTPMManufacturer))
	require.NoError(t, err, "a listed duplicate with its own purpose stopped the bundle")
}

// A record a list superseded is not an effective grant: importing its
// certificate into an unmanaged purpose replaces the hidden record and the
// grant exists, while the list's withdrawal of the root from its own
// purpose stays.
func TestRootListImport_SupersededRecordIntoAnotherPurpose(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	old := generateTestCert(t, "Superseded")
	require.NoError(t, store.Add(ctx, old, purposeOpts(PurposeTPMManufacturer)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, generateTestCert(t, "Listed")))
	require.NoError(t, err)
	_, _, err = store.Get(ctx, Fingerprint(old))
	require.ErrorIs(t, err, ErrCertificateNotFound)

	require.ErrorIs(t, store.Add(ctx, old, purposeOpts(PurposeTPMManufacturer)), errRootListManaged, "the managed purpose takes no import")
	require.NoError(t, store.Add(ctx, old, purposeOpts(PurposeUserCA)), "the superseded record held off the import")
	_, meta, err := store.Get(ctx, Fingerprint(old))
	require.NoError(t, err)
	assert.Equal(t, PurposeUserCA, meta.Purpose)
	userCA, err := store.GetByPurpose(ctx, PurposeUserCA)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(old)}, fingerprints(userCA))
	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Contains(t, snap.Removed, Fingerprint(old), "the TPM list's withdrawal was lost")
	require.ErrorIs(t, store.Add(ctx, old, purposeOpts(PurposeUserCA)), ErrCertificateExists, "the grant is now held")
}

// Page orders the whole effective set, the roots a list carries included,
// by the requested field and order before it cuts pages: a listed root
// sorts among the individual records across a page boundary, and a field
// the records do not have is refused.
func TestDAOStorePage_OrdersTheEffectiveSet(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	require.NoError(t, store.Add(ctx, generateTestCert(t, "B individual"), purposeOpts(PurposeUserCA)))
	require.NoError(t, store.Add(ctx, generateTestCert(t, "Z individual"), purposeOpts(PurposeUserCA)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, generateTestCert(t, "A listed"), generateTestCert(t, "M listed")))
	require.NoError(t, err)

	subjects := func(order int) []string {
		var got []string
		for page := 1; ; page++ {
			result, err := store.Page(ctx, qrdbsdk.PageQuery{Page: page, PageSize: 3, SortField: "Subject", SortOrder: order})
			require.NoError(t, err)
			for _, entity := range result.Entities {
				got = append(got, entity.Subject)
			}
			if !result.HasMore {
				return got
			}
		}
	}
	asc := subjects(qrdbsdk.DAOSortAscending)
	require.Len(t, asc, 4)
	assert.True(t, sort.StringsAreSorted(asc), "ascending pages: %v", asc)
	desc := subjects(qrdbsdk.DAOSortDescending)
	require.Len(t, desc, 4)
	for i := range asc {
		assert.Equal(t, asc[len(asc)-1-i], desc[i], "descending pages: %v", desc)
	}

	_, err = store.Page(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 3, SortField: "NoSuchField"})
	require.ErrorIs(t, err, errInvalidSortField)
}

// A removal or reclassification and a list another store instance applies
// to the root's purpose are serialized by the write guard: the list waits
// for the change judged before it, so the change commits and stays (it is
// never refused after it was written), and the first list then reads the
// changed record: a removed root stays withdrawn, a quarantined one leaves
// the purpose.
func TestRootListOwnership_ChangeRacingAnApply(t *testing.T) {
	for _, op := range []string{"quarantine", "remove"} {
		t.Run(op, func(t *testing.T) {
			store, other := newSharedTrustStores(t)
			ctx := context.Background()
			auth := newTestListAuthority(t, "authority")
			root := generateTestCert(t, "Root")
			kept := generateTestCert(t, "Kept")
			require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))
			applied := make(chan error, 1)
			store.ownershipChecked = func() {
				store.ownershipChecked = nil
				go func() {
					_, err := other.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, kept))
					applied <- err
				}()
				select {
				case err := <-applied:
					t.Errorf("a list was applied inside a judged change: %v", err)
					// Hand the result back: the test reads it once more below.
					applied <- err
				case <-time.After(50 * time.Millisecond):
				}
			}

			var err error
			if op == "quarantine" {
				_, err = store.SetPurpose(ctx, Fingerprint(root), PurposeSynced)
			} else {
				err = store.Delete(ctx, Fingerprint(root))
			}
			require.NoError(t, err, "the change judged before the list")
			require.NoError(t, <-applied)

			entity, err := store.dao.Get(ctx, store.computeID(Fingerprint(root)))
			require.NoError(t, err)
			snap, err := store.platformRootSnapshot(context.Background())
			require.NoError(t, err)
			if op == "quarantine" {
				assert.Equal(t, string(PurposeSynced), entity.Purpose)
				assert.Contains(t, snap.Quarantined, Fingerprint(root))
			} else {
				assert.True(t, entity.Removed, "the removal was undone")
				assert.Contains(t, snap.Removed, Fingerprint(root), "the removal's withdrawal was lost")
			}
		})
	}
}

// A first list and a removal racing it in another store instance: the
// removal waits for the list, which read the root's record and withdrew it,
// and is then refused as the list's to change; the root stays withdrawn.
func TestRootListOwnership_RemovalRacingAFirstList(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Root")
	kept := generateTestCert(t, "Kept")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))
	removed := make(chan error, 1)
	store.listRead = func() {
		store.listRead = nil
		go func() { removed <- other.Delete(ctx, Fingerprint(root)) }()
		select {
		case err := <-removed:
			t.Errorf("a removal committed inside a list apply: %v", err)
			// Hand the result back: the test reads it once more below.
			removed <- err
		case <-time.After(50 * time.Millisecond):
		}
	}
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, kept))
	require.NoError(t, err)
	require.ErrorIs(t, <-removed, errRootListManaged)

	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Contains(t, snap.Removed, Fingerprint(root))
}

// An import that restores a tombstoned root and a first list of its
// purpose in another store instance are serialized: the list, applied
// after the import committed, reads the restored record and withdraws it,
// so the root is never left with neither its tombstone nor a withdrawal.
func TestRootListImport_RacingAFirstList(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Root")
	kept := generateTestCert(t, "Kept")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, store.Delete(ctx, Fingerprint(root)))
	applied := make(chan error, 1)
	store.ownershipChecked = func() {
		store.ownershipChecked = nil
		go func() {
			_, err := other.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, kept))
			applied <- err
		}()
		select {
		case err := <-applied:
			t.Errorf("a list was applied inside a judged import: %v", err)
			// Hand the result back: the test reads it once more below.
			applied <- err
		case <-time.After(50 * time.Millisecond):
		}
	}
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, <-applied)

	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Contains(t, snap.Removed, Fingerprint(root), "the imported root escaped the first list's withdrawal")
	_, _, err = store.Get(ctx, Fingerprint(root))
	assert.ErrorIs(t, err, ErrCertificateNotFound)
}

// Two writers replace a held list with equal-sequence lists: the second
// offers its list after the first has read the held list and before it
// writes. The second waits for the first to commit, is judged against the
// first's list and refused as stale, and the held position, roots and
// withdrawals are the first's together. A replacement that wrote without
// the guard, or overwrote the record it judged, lets the second through.
func TestApplyRootList_CompetingReplacementsOfAHeldList(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	first := generateTestCert(t, "First")
	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, first))
	require.NoError(t, err)

	roots := []*x509.Certificate{generateTestCert(t, "Root A"), generateTestCert(t, "Root B")}
	mine := auth.signedList(t, PurposeTPMManufacturer, 2, roots[0])
	theirs := auth.signedList(t, PurposeTPMManufacturer, 2, roots[1])
	competing := make(chan error, 1)
	store.listRead = func() {
		store.listRead = nil
		go func() {
			_, err := other.ApplyRootList(ctx, a, theirs)
			competing <- err
		}()
		select {
		case err := <-competing:
			t.Errorf("a competing list was applied between the held list's read and its replacement: %v", err)
			competing <- err
		case <-time.After(50 * time.Millisecond):
		}
	}
	pos, err := store.ApplyRootList(ctx, a, mine)
	require.NoError(t, err)
	require.ErrorIs(t, <-competing, ErrRootListStale)
	winner := 0
	results := []struct{ pos RootListPosition }{{pos: pos}}

	held, ok, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, results[winner].pos, held)
	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(roots[winner])}, fingerprints(anchors))
	snap, err := store.platformRootSnapshot(context.Background())
	require.NoError(t, err)
	assert.Equal(t, []RootListPosition{held}, snap.Positions)
	assert.Equal(t, []string{Fingerprint(first)}, snap.Removed)
}
