package ca

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// deleteFailingStore fails its first failDeletes Delete calls.
type deleteFailingStore struct {
	storage.Backend
	failDeletes int
}

func (s *deleteFailingStore) Delete(ctx context.Context, key string) error {
	if s.failDeletes > 0 {
		s.failDeletes--
		return errors.New("store down")
	}
	return s.Backend.Delete(ctx, key)
}

func putDeferredIssuance(t *testing.T, store storage.Backend, key, serial string) {
	t.Helper()
	buf, err := json.Marshal(tlog.CertIssued{SHA256: "00", Serial: serial, Profile: ProfileNameCA})
	require.NoError(t, err)
	require.NoError(t, store.Put(context.Background(), deferredIssuanceKeyPrefix+key, buf))
}

// TestRecordCAIssued_NoRevocationStoreReturnsAppendError checks that a CA
// with no revocation store returns the failed append's error instead of
// panicking on the store it would defer the entry to.
func TestRecordCAIssued_NoRevocationStoreReturnsAppendError(t *testing.T) {
	c := &CA{transparencyLog: failingTlog{}}
	cert := &x509.Certificate{Raw: []byte("ca-cert"), SerialNumber: big.NewInt(1)}
	var err error
	require.NotPanics(t, func() { err = c.recordCAIssued(context.Background(), cert) })
	require.ErrorIs(t, err, errTlogDown)
}

// TestFlushDeferredIssuance_DeleteFailureDoesNotAppendTwice checks that an
// entry appended whose stored copy could not be deleted is deleted, not
// appended again, by the next flush.
func TestFlushDeferredIssuance_DeleteFailureDoesNotAppendTwice(t *testing.T) {
	rec := &tlogRecorder{}
	store := &deleteFailingStore{Backend: storage.NewMemory(), failDeletes: 1}
	c := &CA{transparencyLog: rec, revocationStore: store}
	putDeferredIssuance(t, store, "1-a", "a")

	require.Error(t, c.FlushDeferredIssuance(context.Background()))
	require.Len(t, rec.entries, 1)

	require.NoError(t, c.FlushDeferredIssuance(context.Background()))
	require.Len(t, rec.entries, 1, "the entry is not appended again")
	require.Zero(t, deferredIssuanceCount(t, c))
}

// TestFlushDeferredIssuance_FlushesEntriesDeferredLater checks that an empty
// backlog does not stop later flushes: an entry another node defers into the
// shared store afterwards is still appended.
func TestFlushDeferredIssuance_FlushesEntriesDeferredLater(t *testing.T) {
	rec := &tlogRecorder{}
	store := storage.NewMemory()
	c := &CA{transparencyLog: rec, revocationStore: store}

	require.NoError(t, c.FlushDeferredIssuance(context.Background()))
	require.Empty(t, rec.entries)

	putDeferredIssuance(t, store, "2-b", "b")
	require.NoError(t, c.FlushDeferredIssuance(context.Background()))
	require.Len(t, rec.entries, 1)
	require.Equal(t, "b", rec.entries[0]["serial"])
	require.Zero(t, deferredIssuanceCount(t, c))
}
