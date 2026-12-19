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

// failNthGetDAO fails the nth Get.
type failNthGetDAO struct {
	qrdbsdk.GenericDAO[*TrustCertEntity]
	n, calls int
}

var errInjectedRead = errors.New("injected read failure")

func (f *failNthGetDAO) Get(ctx context.Context, id uint64) (*TrustCertEntity, error) {
	f.calls++
	if f.calls == f.n {
		return nil, errInjectedRead
	}
	return f.GenericDAO.Get(ctx, id)
}

// A seed that fails after it has staged its first roots publishes nothing:
// a second store reads no root the seed staged, and the stored root is not
// marked as a config root.
func TestDAOStore_SeedConfig_FailurePublishesNothing(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	stored := generateTestCert(t, "Stored CA")
	first := generateTestCert(t, "First CA")
	second := generateTestCert(t, "Second CA")
	require.NoError(t, store.Add(ctx, stored, purposeOpts(PurposeIDevIDIssuer)))

	seeder := &DAOStore{dao: &failNthGetDAO{GenericDAO: store.dao, n: 3}, idGen: store.idGen, lists: store.lists, listIDGen: store.listIDGen, guard: store.guard, guardIDGen: store.guardIDGen, batch: store.batch, guardKey: store.guardKey}
	err := seeder.SeedConfig(ctx, []ConfigRoot{
		{Cert: stored, Purpose: PurposeIDevIDIssuer},
		{Cert: first, Purpose: PurposeIDevIDIssuer},
		{Cert: second, Purpose: PurposeIDevIDIssuer},
	})
	require.ErrorIs(t, err, errInjectedRead)

	for _, cert := range []*x509.Certificate{first, second} {
		_, _, err := store.Get(ctx, Fingerprint(cert))
		require.ErrorIs(t, err, ErrCertificateNotFound)
	}
	record, err := store.dao.Get(ctx, store.computeID(Fingerprint(stored)))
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
