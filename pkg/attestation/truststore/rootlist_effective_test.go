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
	"sync"
	"testing"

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
// as user-ca and also carried by the TPM list can lose its user-ca grant
// while the TPM list keeps carrying it, and that withdrawal of the user-ca
// grant withdraws nothing the TPM list grants (docs/SPEC.md
// trust-root-list-sync).
func TestRootList_IndividualGrantBesideAListIsWithdrawable(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	both := generateTestCert(t, "In both stores")
	require.NoError(t, store.Add(ctx, both, purposeOpts(PurposeUserCA)))
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, both))
	require.NoError(t, err)

	_, err = store.SetPurpose(ctx, Fingerprint(both), PurposeSynced)
	require.NoError(t, err, "quarantine of the user-ca grant")
	snap, err := store.PlatformRootSnapshot()
	require.NoError(t, err)
	assert.NotContains(t, snap.Quarantined, Fingerprint(both), "the TPM list still carries it")
	require.NoError(t, store.Delete(ctx, Fingerprint(both)), "removal of the individual grant")

	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(both)}, fingerprints(anchors))
	userCA, err := store.GetByPurpose(ctx, PurposeUserCA)
	require.NoError(t, err)
	assert.Empty(t, userCA)
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.NotContains(t, removed, Fingerprint(both))
	snap, err = store.PlatformRootSnapshot()
	require.NoError(t, err)
	assert.NotContains(t, snap.Removed, Fingerprint(both))
	_, meta, err := store.Get(ctx, Fingerprint(both))
	require.NoError(t, err)
	assert.Equal(t, PurposeTPMManufacturer, meta.Purpose)
}

// A list that drops a root withdraws it from its own purpose: a root the
// current TPM list carries stays trusted when the image-signer list drops
// it.
func TestPlatformRootSnapshot_ListWithdrawalKeepsItsPurpose(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	shared := generateTestCert(t, "Shared root")
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, shared))
	require.NoError(t, err)
	_, err = store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 1, shared))
	require.NoError(t, err)
	_, err = store.ApplyRootList(ctx, auth.authority(PurposeImageSigner), auth.signedList(t, PurposeImageSigner, 2))
	require.NoError(t, err)

	snap, err := store.PlatformRootSnapshot()
	require.NoError(t, err)
	assert.NotContains(t, snap.Removed, Fingerprint(shared), "the current TPM list carries the root")
	removed, err := store.RemovedFingerprints()
	require.NoError(t, err)
	assert.NotContains(t, removed, Fingerprint(shared))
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

	snap, err := store.PlatformRootSnapshot()
	require.NoError(t, err)
	assert.Contains(t, snap.Quarantined, Fingerprint(root))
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
	require.ErrorIs(t, store.Add(ctx, fresh, purposeOpts(PurposeTPMManufacturer)), ErrRootListManaged)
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
	_, err := store.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, listed))
	require.NoError(t, err)

	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	var want, got []string
	for _, meta := range metas {
		want = append(want, meta.Fingerprint)
	}
	for page := 1; ; page++ {
		result, err := store.Page(ctx, qrdbsdk.PageQuery{Page: page, PageSize: 1})
		require.NoError(t, err)
		assert.Equal(t, len(metas), result.Total)
		for _, entity := range result.Entities {
			got = append(got, entity.Fingerprint)
		}
		if !result.HasMore {
			break
		}
	}
	assert.ElementsMatch(t, want, got)
	assert.Contains(t, got, Fingerprint(listed))
}

// A removal or reclassification judged before a list took over the root's
// purpose does not report success: a list another store instance applies
// between the ownership read and the write leaves the record as it was and
// the change refused.
func TestRootListOwnership_ChangeRacingAnApply(t *testing.T) {
	for _, op := range []string{"quarantine", "remove"} {
		t.Run(op, func(t *testing.T) {
			store, other := newSharedTrustStores(t)
			ctx := context.Background()
			auth := newTestListAuthority(t, "authority")
			root := generateTestCert(t, "Root")
			require.NoError(t, store.Add(ctx, root, purposeOpts(PurposeTPMManufacturer)))
			store.ownershipChecked = func() {
				store.ownershipChecked = nil
				_, err := other.ApplyRootList(ctx, auth.authority(PurposeTPMManufacturer), auth.signedList(t, PurposeTPMManufacturer, 1, root))
				require.NoError(t, err)
			}

			var err error
			if op == "quarantine" {
				_, err = store.SetPurpose(ctx, Fingerprint(root), PurposeSynced)
			} else {
				err = store.Delete(ctx, Fingerprint(root))
			}
			require.ErrorIs(t, err, ErrRootListManaged, "the change reported success after a list took over the purpose")
			entity, err := store.dao.Get(ctx, store.computeID(Fingerprint(root)))
			require.NoError(t, err)
			assert.False(t, entity.Removed, "the removal was left in place")
			assert.Equal(t, string(PurposeTPMManufacturer), entity.Purpose, "the reclassification was left in place")
		})
	}
}

// Two writers that both read the held list replace it with equal-sequence
// lists: exactly one succeeds, the other is judged against the winner and
// refused as stale, and the held position, roots and withdrawals are the
// winner's together.
func TestApplyRootList_CompetingReplacementsOfAHeldList(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	auth := newTestListAuthority(t, "authority")
	a := auth.authority(PurposeTPMManufacturer)
	first := generateTestCert(t, "First")
	_, err := store.ApplyRootList(ctx, a, auth.signedList(t, PurposeTPMManufacturer, 1, first))
	require.NoError(t, err)

	var read sync.WaitGroup
	read.Add(2)
	barrier := func() func() {
		var once sync.Once
		return func() { once.Do(func() { read.Done(); read.Wait() }) }
	}
	store.listRead, other.listRead = barrier(), barrier()

	roots := []*x509.Certificate{generateTestCert(t, "Root A"), generateTestCert(t, "Root B")}
	type outcome struct {
		pos RootListPosition
		err error
	}
	results := make([]outcome, 2)
	var wg sync.WaitGroup
	for i, writer := range []*DAOStore{store, other} {
		signed := auth.signedList(t, PurposeTPMManufacturer, 2, roots[i])
		wg.Add(1)
		go func() {
			defer wg.Done()
			pos, err := writer.ApplyRootList(ctx, a, signed)
			results[i] = outcome{pos: pos, err: err}
		}()
	}
	wg.Wait()

	winner := -1
	for i, r := range results {
		if r.err == nil {
			require.Equal(t, -1, winner, "both equal-sequence replacements succeeded")
			winner = i
			continue
		}
		require.ErrorIs(t, r.err, ErrRootListStale)
	}
	require.NotEqual(t, -1, winner, "neither replacement succeeded")

	held, ok, err := store.RootListPosition(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, results[winner].pos, held)
	anchors, err := store.Anchors(ctx, PurposeTPMManufacturer)
	require.NoError(t, err)
	assert.Equal(t, []string{Fingerprint(roots[winner])}, fingerprints(anchors))
	snap, err := store.PlatformRootSnapshot()
	require.NoError(t, err)
	assert.Equal(t, []RootListPosition{held}, snap.Positions)
	assert.Equal(t, []string{Fingerprint(first)}, snap.Removed)
}
