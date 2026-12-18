package truststore

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// seedErr drops seedConfigRoot's created record, keeping its error.
func seedErr(_ *TrustCertEntity, err error) error { return err }

// racingStore returns a second DAOStore over store's records whose first
// Get runs race right after its read: the other writer wins in between.
// The second store holds a write guard of its own, so race writes as a
// writer outside its guard would: these tests cover the record swaps that
// stand behind the guard.
func racingStore(t *testing.T, store *DAOStore, race func()) *DAOStore {
	t.Helper()
	apart := newTestDAOTrustStore(t)
	return &DAOStore{
		dao:        &withdrawAfterGetDAO{GenericDAO: store.dao, withdraw: race},
		idGen:      store.idGen,
		lists:      store.lists,
		listIDGen:  store.listIDGen,
		guard:      apart.guard,
		guardIDGen: apart.guardIDGen,
	}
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

	loser := racingStore(t, store, func() {
		require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))
		_, err := store.SetPurpose(ctx, fp, PurposeSynced)
		require.NoError(t, err)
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

	loser := racingStore(t, store, func() {
		require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))
		_, err := store.SetPurpose(ctx, fp, PurposeSynced)
		require.NoError(t, err)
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

	stale := racingStore(t, store, func() {
		require.NoError(t, store.Delete(ctx, fp))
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

// failNthSaveDAO fails the nth SaveIfAbsent.
type failNthSaveDAO struct {
	qrdbsdk.GenericDAO[*TrustCertEntity]
	n, calls int
}

var errInjectedSave = errors.New("injected save failure")

func (f *failNthSaveDAO) SaveIfAbsent(ctx context.Context, e *TrustCertEntity) (bool, error) {
	f.calls++
	if f.calls == f.n {
		return false, errInjectedSave
	}
	return f.GenericDAO.SaveIfAbsent(ctx, e)
}

// A seed whose write fails rolls back the roots it created, so a rejected
// startup publishes nothing new; a root that was already stored stays.
func TestDAOStore_SeedConfig_FailureRollsBack(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	stored := generateTestCert(t, "Stored CA")
	first := generateTestCert(t, "First CA")
	second := generateTestCert(t, "Second CA")
	require.NoError(t, store.Add(ctx, stored, purposeOpts(PurposeIDevIDIssuer)))

	seeder := &DAOStore{dao: &failNthSaveDAO{GenericDAO: store.dao, n: 2}, idGen: store.idGen, lists: store.lists, listIDGen: store.listIDGen, guard: store.guard, guardIDGen: store.guardIDGen}
	err := seeder.SeedConfig(ctx, []ConfigRoot{
		{Cert: stored, Purpose: PurposeIDevIDIssuer},
		{Cert: first, Purpose: PurposeIDevIDIssuer},
		{Cert: second, Purpose: PurposeIDevIDIssuer},
	})
	require.ErrorIs(t, err, errInjectedSave)

	for _, cert := range []*x509.Certificate{first, second} {
		_, _, err := store.Get(ctx, Fingerprint(cert))
		require.ErrorIs(t, err, ErrCertificateNotFound)
	}
	_, _, err = store.Get(ctx, Fingerprint(stored))
	require.NoError(t, err)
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
