package truststore

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The request's Source is provenance only: an operator re-importing a
// removed config root under the label "config" restores it.
func TestDAOStore_Add_SourceLabelConfigRestoresRemovedRoot(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Config CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.SeedConfig(ctx, []ConfigRoot{{Cert: cert, Purpose: PurposeIDevIDIssuer}}))
	require.NoError(t, store.Delete(ctx, fp))

	// The startup seed keeps the removal...
	require.NoError(t, store.SeedConfig(ctx, []ConfigRoot{{Cert: cert, Purpose: PurposeIDevIDIssuer}}))
	_, _, err := store.Get(ctx, fp)
	require.ErrorIs(t, err, ErrCertificateNotFound)

	// ...an operator's import labelled "config" restores the root.
	err = store.Add(ctx, cert, &AddCertificateOptions{Purpose: PurposeIDevIDIssuer, Source: SourceConfig})
	require.NoError(t, err)
	_, meta, err := store.Get(ctx, fp)
	require.NoError(t, err)
	assert.Equal(t, PurposeIDevIDIssuer, meta.Purpose)
}

// SeedConfig validates every root before it writes any.
func TestDAOStore_SeedConfig_ValidatesBeforeWriting(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	good := generateTestCert(t, "Good CA")

	err := store.SeedConfig(ctx, []ConfigRoot{{Cert: good, Purpose: PurposeIDevIDIssuer}, {Cert: nil, Purpose: PurposeIDevIDIssuer}})
	require.ErrorIs(t, err, ErrInvalidCertificate)
	err = store.SeedConfig(ctx, []ConfigRoot{{Cert: good, Purpose: PurposeIDevIDIssuer}, {Cert: good, Purpose: PurposeSynced}})
	require.ErrorIs(t, err, ErrNotAnchorPurpose)

	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, metas, "a rejected seed writes nothing")
}

// raceBatch runs race once, right before the first guarded batch commits:
// the record a writer judged changes between its read and its write.
type raceBatch struct {
	kvstore.MultiGuardedBatchKVStore
	race func()
}

func (r *raceBatch) PutAllIfAllUnchanged(ctx context.Context, guards []kvstore.Guard, writes []kvstore.KV) (bool, error) {
	if race := r.race; race != nil {
		r.race = nil
		race()
	}
	return r.MultiGuardedBatchKVStore.PutAllIfAllUnchanged(ctx, guards, writes)
}

// racingStore returns store's records seen by a writer whose first guarded
// batch loses to race: race writes the records directly, as a writer
// outside the guard would, so these tests cover the record guards that
// stand behind the write guard.
func racingStore(store *DAOStore, race func()) *DAOStore {
	return &DAOStore{
		dao:        store.dao,
		idGen:      store.idGen,
		lists:      store.lists,
		listIDGen:  store.listIDGen,
		guard:      store.guard,
		guardIDGen: store.guardIDGen,
		batch:      &raceBatch{MultiGuardedBatchKVStore: store.batch, race: race},
		guardKey:   store.guardKey,
		revisionID: store.revisionID,
	}
}

// writeRecord stores cert's record as change leaves it, outside the guard.
func writeRecord(t *testing.T, store *DAOStore, cert *x509.Certificate, change func(*TrustCertEntity)) {
	t.Helper()
	ctx := context.Background()
	entity := newTrustCertEntity(cert, PurposeIDevIDIssuer, "")
	entity.SetEntityID(store.computeID(entity.Fingerprint))
	change(entity)
	require.NoError(t, store.dao.Save(ctx, entity))
}

// A restore that read a tombstone loses to a restore + quarantine written
// since: the quarantine stands and the loser reports the root as present.
func TestDAOStore_Add_ConcurrentRestoreKeepsQuarantine(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Removed CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))
	require.NoError(t, store.Delete(ctx, fp))

	loser := racingStore(store, func() {
		writeRecord(t, store, cert, func(e *TrustCertEntity) {
			e.Removed = false
			e.Purpose = string(PurposeSynced)
		})
	})
	err := loser.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer))
	require.ErrorIs(t, err, ErrCertificateExists)

	_, meta, err := store.Get(ctx, fp)
	require.NoError(t, err)
	assert.Equal(t, PurposeSynced, meta.Purpose, "the winner's quarantine stands")
	anchors, err := store.Anchors(ctx, PurposeIDevIDIssuer)
	require.NoError(t, err)
	assert.Empty(t, anchors)
}

// A new import that read no record loses to one created since.
func TestDAOStore_Add_ConcurrentCreateKeepsWinner(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "New CA")
	fp := Fingerprint(cert)

	loser := racingStore(store, func() {
		writeRecord(t, store, cert, func(e *TrustCertEntity) { e.Purpose = string(PurposeSynced) })
	})
	err := loser.Add(ctx, cert, purposeOpts(PurposeUserCA))
	require.ErrorIs(t, err, ErrCertificateExists)

	_, meta, err := store.Get(ctx, fp)
	require.NoError(t, err)
	assert.Equal(t, PurposeSynced, meta.Purpose)
}

// A quarantine whose read passed loses to a removal written since: the
// root stays removed and an operator's import restores it.
func TestDAOStore_SetPurpose_ConcurrentDeleteWins(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Deleted CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))

	stale := racingStore(store, func() {
		writeRecord(t, store, cert, func(e *TrustCertEntity) { e.Removed = true })
	})
	_, err := stale.SetPurpose(ctx, fp, PurposeSynced)
	require.ErrorIs(t, err, ErrCertificateNotFound)

	_, _, err = store.Get(ctx, fp)
	require.ErrorIs(t, err, ErrCertificateNotFound, "the removal is not resurrected")
	_, metas, err := store.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, metas)

	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)), "a later import is not skipped")
}

// A config seed that read a live root loses to a quarantine written since:
// the seed is judged again and the quarantine survives.
func TestDAOStore_SeedConfig_ConcurrentWithdrawalSurvives(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Operator CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))

	seeder := racingStore(store, func() {
		writeRecord(t, store, cert, func(e *TrustCertEntity) { e.Purpose = string(PurposeSynced) })
	})
	require.NoError(t, seeder.SeedConfig(ctx, []ConfigRoot{{Cert: cert, Purpose: PurposeIDevIDIssuer}}))

	_, meta, err := store.Get(ctx, fp)
	require.NoError(t, err)
	assert.Equal(t, PurposeSynced, meta.Purpose, "the seed replaced the quarantine")
	anchors, err := store.Anchors(ctx, PurposeIDevIDIssuer)
	require.NoError(t, err)
	assert.Empty(t, anchors)
}

// A seed that fails after it has staged its first roots publishes nothing:
// a second store reads no root the seed staged, and the stored root is not
// marked as a config root.
func TestDAOStore_SeedConfig_FailurePublishesNothing(t *testing.T) {
	store, other := newSharedTrustStores(t)
	ctx := context.Background()
	stored := generateTestCert(t, "Stored CA")
	first := generateTestCert(t, "First CA")
	second := generateTestCert(t, "Second CA")
	require.NoError(t, store.Add(ctx, stored, purposeOpts(PurposeIDevIDIssuer)))

	// The seed stages the stored root's mark and the first root, then
	// fails reading the second root's record.
	unreadable := newTrustCertEntity(second, PurposeIDevIDIssuer, SourceConfig)
	unreadable.SetEntityID(store.computeID(unreadable.Fingerprint))
	key, err := entityKey(store.dao, unreadable)
	require.NoError(t, err)
	require.NoError(t, store.batch.Put(ctx, key, []byte("not a record")))
	err = store.SeedConfig(ctx, []ConfigRoot{
		{Cert: stored, Purpose: PurposeIDevIDIssuer},
		{Cert: first, Purpose: PurposeIDevIDIssuer},
		{Cert: second, Purpose: PurposeIDevIDIssuer},
	})
	require.ErrorIs(t, err, ErrStorageRead)

	_, _, err = other.Get(ctx, Fingerprint(first))
	require.ErrorIs(t, err, ErrCertificateNotFound, "the failed seed published a root")
	record, err := other.dao.Get(ctx, other.computeID(Fingerprint(stored)))
	require.NoError(t, err)
	require.False(t, record.ConfigSeeded, "the failed seed marked a stored root")
}

// Page paginates the live roots: pages full of tombstones neither hide a
// live root nor count in Total.
func TestDAOStore_Page_PaginatesLiveRoots(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	var live []string
	for i, name := range []string{"A", "B", "C", "D", "E", "F"} {
		cert := generateTestCert(t, "Page CA "+name)
		require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))
		if i < 4 {
			require.NoError(t, store.Delete(ctx, Fingerprint(cert)))
			continue
		}
		live = append(live, Fingerprint(cert))
	}

	var seen []string
	for page := 1; ; page++ {
		result, err := store.Page(ctx, qrdbsdk.PageQuery{Page: page, PageSize: 1})
		require.NoError(t, err)
		assert.Equal(t, 2, result.Total)
		if page <= 2 {
			require.Len(t, result.Entities, 1, "page %d", page)
		}
		for _, e := range result.Entities {
			seen = append(seen, e.Fingerprint)
		}
		if !result.HasMore {
			break
		}
		require.Less(t, page, 3)
	}
	assert.ElementsMatch(t, live, seen)

	result, err := store.Page(ctx, qrdbsdk.PageQuery{Page: 3, PageSize: 1})
	require.NoError(t, err)
	assert.Empty(t, result.Entities)
	assert.False(t, result.HasMore)
}
