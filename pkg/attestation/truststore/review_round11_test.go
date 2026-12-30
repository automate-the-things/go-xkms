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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An import into PurposeSynced of a root only a held list carries is
// refused as a root already present: the import permission never
// quarantines, and so never withdraws, an anchor a signed list grants.
func TestImport_ListHeldRootIsNotQuarantinedByAnImport(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Listed Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)

	err = store.Add(ctx, root, purposeOpts(PurposeSynced))
	require.ErrorIs(t, err, ErrCertificateExists, "an import quarantined a root a signed list carries")

	anchors, err := store.GetByPurpose(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Contains(t, fingerprints(anchors), Fingerprint(root), "the list's root stopped anchoring after a refused import")
	quarantined, err := store.CertificatesByPurpose(PurposeSynced)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(quarantined), Fingerprint(root))
}

// An anchor read never returns a root from a list grant read before a newer
// list dropped the root and its quarantine record was removed: the root was
// quarantined before the update and absent after it, so no state of the
// store ever anchored it.
func TestGetByPurpose_OldListGrantWithLaterQuarantineRemovalIsNotReturned(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Quarantined Listed Root")
	successor := generateTestCert(t, "Successor Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
	require.NoError(t, err)
	_, err = store.SetPurpose(ctx, Fingerprint(root), PurposeSynced)
	require.NoError(t, err)

	store.anchorsRead = func() {
		store.anchorsRead = nil
		_, err := other.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 2, successor))
		require.NoError(t, err)
		require.NoError(t, other.Delete(ctx, Fingerprint(root)))
	}
	anchors, err := store.GetByPurpose(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.NotContains(t, fingerprints(anchors), Fingerprint(root), "an old list grant was combined with a later quarantine removal")
	assert.Equal(t, []string{Fingerprint(successor)}, fingerprints(anchors))
}

// A quarantined root a list carries is listed once, under PurposeSynced:
// neither List nor Page reports the list's grant of it, and the page count
// agrees with Anchors.
func TestList_QuarantinedListRootIsNotAnActiveRootOfItsListPurpose(t *testing.T) {
	store, _ := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	root := generateTestCert(t, "Quarantined Listed Root")
	kept := generateTestCert(t, "Kept Listed Root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root, kept))
	require.NoError(t, err)
	_, err = store.SetPurpose(ctx, Fingerprint(root), PurposeSynced)
	require.NoError(t, err)

	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	purposes := map[string][]CertPurpose{}
	for _, meta := range metas {
		purposes[meta.Fingerprint] = append(purposes[meta.Fingerprint], meta.Purpose)
	}
	assert.Equal(t, []CertPurpose{PurposeSynced}, purposes[Fingerprint(root)], "the quarantined root is still listed under its list's purpose")
	assert.Equal(t, []CertPurpose{PurposeTPMManufacturer}, purposes[Fingerprint(kept)])

	page, err := store.Page(ctx, qrdbsdk.PageQuery{Page: 1, PageSize: 10})
	require.NoError(t, err)
	assert.Equal(t, 2, page.Total, "the page counts the quarantined root's list grant")
	var tpm []string
	for _, entity := range page.Entities {
		if CertPurpose(entity.Purpose) == PurposeTPMManufacturer {
			tpm = append(tpm, entity.Fingerprint)
		}
	}
	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, fingerprints(anchors), tpm, "the administrative view of the purpose differs from its anchors")
}

// writeListWithoutGuard stores a first list of purpose carrying roots the
// way a node of an older build applies one during a rolling upgrade: with
// no write guard.
func writeListWithoutGuard(t *testing.T, store *DAOStore, purpose CertPurpose, roots ...*x509.Certificate) {
	t.Helper()
	list := &TrustRootListEntity{Purpose: string(purpose), Sequence: 1}
	for _, root := range roots {
		list.Roots = append(list.Roots, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})))
	}
	list.SetEntityID(store.rootListID(purpose))
	saved, err := store.lists.SaveIfAbsent(context.Background(), list)
	require.NoError(t, err)
	require.True(t, saved)
}

// Finding 5: an import restoring a tombstoned root is judged with no list
// of its purpose held; a node of an older build then applies a first list
// of that purpose without the write guard, before the import commits. The
// import's batch is guarded on the list's absence, so it is refused, judged
// again against the list and refused as list-managed: the tombstone stays.
func TestImport_TombstoneRestoreRacingAnUnguardedFirstList(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	root := generateTestCert(t, "Root")
	kept := generateTestCert(t, "Kept")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))
	require.NoError(t, store.Delete(ctx, Fingerprint(root)))
	checks := 0
	store.ownershipChecked = func() {
		checks++
		if checks == 1 {
			writeListWithoutGuard(t, other, PurposeTPMManufacturer, kept)
		}
	}

	err := store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer))
	require.ErrorIs(t, err, errRootListManaged)
	entity, err := store.dao.Get(ctx, store.computeID(Fingerprint(root)))
	require.NoError(t, err)
	assert.True(t, isTombstone(entity), "the import cleared the tombstone a first list judged")
}

// Finding 5, the same race for a reclassification: a move into a purpose
// is judged with no list of it held, and an unguarded first list of the
// purpose lands before the move commits. The move is judged again and
// refused; the record keeps its purpose.
func TestSetPurpose_MoveRacingAnUnguardedFirstList(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	root := generateTestCert(t, "Root")
	kept := generateTestCert(t, "Kept")
	require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeGeneral)))
	checks := 0
	store.ownershipChecked = func() {
		checks++
		if checks == 1 {
			writeListWithoutGuard(t, other, PurposeTPMManufacturer, kept)
		}
	}

	_, err := store.SetPurpose(ctx, Fingerprint(root), PurposeTPMManufacturer)
	require.ErrorIs(t, err, errRootListManaged)
	entity, err := store.dao.Get(ctx, store.computeID(Fingerprint(root)))
	require.NoError(t, err)
	assert.Equal(t, string(PurposeGeneral), entity.Purpose)
}

// Finding 7: the seed reads its roots' records, however long that takes,
// without the write guard; the lease bounds only the commit. A seed whose
// reads take longer than the whole lease still seeds every root, where a
// seed reading under the lease ran past it and failed on every start.
func TestSeedConfig_ReadsLongerThanTheLeaseStillSeed(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	store.guardLease = 300 * time.Millisecond
	store.seedRootRead = func() { time.Sleep(100 * time.Millisecond) }
	var roots []ConfigRoot
	for _, name := range []string{"Seed A", "Seed B", "Seed C", "Seed D"} {
		roots = append(roots, ConfigRoot{Cert: generateTestCert(t, name), Purpose: PurposeTPMManufacturer})
	}

	require.NoError(t, store.SeedConfig(ctx, roots))
	for _, root := range roots {
		entity, err := store.dao.Get(ctx, store.computeID(Fingerprint(root.Cert)))
		require.NoError(t, err)
		assert.True(t, entity.ConfigSeeded)
		assert.False(t, isTombstone(entity))
	}
}
