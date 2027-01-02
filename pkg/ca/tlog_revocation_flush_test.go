package ca

import (
	"context"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// stopTlog stands for a node that stops as the entry is appended: the store
// is gone with it, so nothing after the append's start is written.
type stopTlog struct{ store *writeFailStore }

func (s *stopTlog) Append(context.Context, string, []byte) error {
	s.store.fail.Store(true)
	return errors.New("node stopped")
}

// putRevocation stores a revocation record of the given serial.
func putRevocation(t *testing.T, store storage.Backend, serial int64, at time.Time, change func(*persistedRevocation)) {
	t.Helper()
	rec := persistedRevocation{Serial: big.NewInt(serial).Text(10), Reason: 1, RevokedAt: at, LogPending: true}
	if change != nil {
		change(&rec)
	}
	buf, err := json.Marshal(rec)
	require.NoError(t, err)
	require.NoError(t, store.Put(context.Background(), revocationKey(big.NewInt(serial))+".json", buf))
}

// loggedSerials returns the serials of the recorded revoked entries.
func loggedSerials(rec *tlogRecorder) []any {
	out := []any{}
	for i, e := range rec.entries {
		if rec.logs[i] == tlog.LogRevocation {
			out = append(out, e["serial"])
		}
	}
	return out
}

// TestRevoke_QueuedEntrySurvivesRestart stops a node after the revocation is
// stored and before its entry is in the log: the CA started next over the
// same store appends the entry, once, without a second Revoke. The stopped
// node's claim on the record is honoured until it lapses.
func TestRevoke_QueuedEntrySurvivesRestart(t *testing.T) {
	ctx := context.Background()
	store := &writeFailStore{Backend: storage.NewMemory()}
	stopped := newTlogHookCAStore(t, &tlogRecorder{}, store)
	cert, err := stopped.SignCSR(ctx, tlogCSR(t, "restart.example.com"), &SignOptions{TenantID: "acme"})
	require.NoError(t, err)
	stopped.transparencyLog = &stopTlog{store: store}
	require.Error(t, stopped.Revoke(ctx, cert.SerialNumber, 1))
	store.fail.Store(false)

	rec := &tlogRecorder{}
	started := newTlogHookCAStore(t, rec, store)
	require.ErrorIs(t, started.FlushPendingRevocations(ctx), ErrRevocationLogPending,
		"the caller is told to try again while the stopped node's claim is live")
	require.Empty(t, loggedSerials(rec))

	started.clock = func() time.Time { return time.Now().Add(2 * revocationLogClaimLease) }
	require.NoError(t, started.FlushPendingRevocations(ctx))
	require.Equal(t, []any{cert.SerialNumber.Text(16)}, loggedSerials(rec))
	require.NoError(t, started.FlushPendingRevocations(ctx))
	require.Len(t, loggedSerials(rec), 1, "a logged revocation is not appended again")
	require.ErrorIs(t, started.Revoke(ctx, cert.SerialNumber, 1), ErrAlreadyRevoked)
}

// TestRevoke_EntryFailureKeepsRevocationAndRetries checks that a revocation
// whose entry the log refuses returns the error and stays in force in the CRL
// and in the status OCSP answers from, and that the flush writes its entry.
func TestRevoke_EntryFailureKeepsRevocationAndRetries(t *testing.T) {
	ctx := context.Background()
	fl := &flakyTlog{}
	c := newTlogHookCA(t, fl)
	serial := pendingRevocation(t, c, fl, "keeps.example.com")

	revoked, err := c.IsRevoked(serial)
	require.NoError(t, err)
	require.True(t, revoked)
	crl, err := c.CRL(ctx)
	require.NoError(t, err)
	require.Contains(t, crlSerials(t, crl), serial.Text(10), "the CRL lists the revoked certificate")

	require.NoError(t, c.FlushPendingRevocations(ctx))
	require.Equal(t, []any{serial.Text(16)}, loggedSerials(&fl.rec))
}

// TestFlushPendingRevocations_GoesOnPastARecordItCannotComplete checks that a
// claimed and a corrupt record are reported and do not hold back the others,
// which are appended oldest first; a record already logged is left alone.
func TestFlushPendingRevocations_GoesOnPastARecordItCannotComplete(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemory()
	rec := &tlogRecorder{}
	now := time.Now()
	putRevocation(t, store, 1, now.Add(-4*time.Hour), func(r *persistedRevocation) {
		r.LogClaim, r.LogClaimUntil = "another node", now.Add(time.Hour)
	})
	putRevocation(t, store, 2, now.Add(-1*time.Hour), nil)
	putRevocation(t, store, 3, now.Add(-2*time.Hour), nil)
	putRevocation(t, store, 4, now.Add(-3*time.Hour), func(r *persistedRevocation) { r.LogPending = false })
	require.NoError(t, store.Put(ctx, revocationKey(big.NewInt(5))+".json", []byte("not a record")))

	c := &CA{transparencyLog: rec, revocationStore: store}
	err := c.FlushPendingRevocations(ctx)
	require.ErrorIs(t, err, ErrRevocationLogPending)
	require.ErrorIs(t, err, ErrRevocationRecordCorrupt)
	require.Equal(t, []any{"3", "2"}, loggedSerials(rec))
}

// countingFailTlog counts the appends it refuses.
type countingFailTlog struct{ calls int }

func (f *countingFailTlog) Append(context.Context, string, []byte) error {
	f.calls++
	return errTlogDown
}

// TestFlushPendingRevocations_StopsWhenTheLogRefuses checks that a log that is
// down is asked once, not once per pending revocation, and that every entry
// is still pending for the next flush.
func TestFlushPendingRevocations_StopsWhenTheLogRefuses(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemory()
	for serial := range int64(3) {
		putRevocation(t, store, serial+1, time.Unix(serial, 0), nil)
	}
	down := &countingFailTlog{}
	c := &CA{transparencyLog: down, revocationStore: store}
	require.ErrorIs(t, c.FlushPendingRevocations(ctx), errTlogDown)
	require.Equal(t, 1, down.calls)

	rec := &tlogRecorder{}
	c.transparencyLog = rec
	require.NoError(t, c.FlushPendingRevocations(ctx))
	require.Equal(t, []any{"1", "2", "3"}, loggedSerials(rec))
}

// scanFailStore fails every Scan.
type scanFailStore struct{ storage.Backend }

func (scanFailStore) Scan(context.Context, string, func(string, []byte) error) error {
	return errStoreDown
}

// TestFlushPendingRevocations_StoreAndContextErrors checks that a store that
// cannot be listed and an ended context are reported, not taken for nothing
// pending; a CA with no log or no store has nothing to flush.
func TestFlushPendingRevocations_StoreAndContextErrors(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemory()
	putRevocation(t, store, 1, time.Now(), nil)
	rec := &tlogRecorder{}

	err := (&CA{transparencyLog: rec, revocationStore: scanFailStore{store}}).FlushPendingRevocations(ctx)
	require.ErrorIs(t, err, ErrStorageError)
	require.ErrorIs(t, err, errStoreDown)

	ended, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, (&CA{transparencyLog: rec, revocationStore: store}).FlushPendingRevocations(ended), context.Canceled)
	require.Empty(t, rec.logs)

	require.NoError(t, (&CA{revocationStore: store}).FlushPendingRevocations(ctx))
	require.NoError(t, (&CA{transparencyLog: rec}).FlushPendingRevocations(ctx))
}
