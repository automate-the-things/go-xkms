package ca

import (
	"context"
	"crypto/x509"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// recordingAppender records each appended entry, or fails every append
// while failing is set.
type recordingAppender struct {
	mu      sync.Mutex
	failing bool
	entries [][]byte
}

func (a *recordingAppender) Append(_ context.Context, _ string, entry []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.failing {
		return errors.New("log unavailable")
	}
	a.entries = append(a.entries, append([]byte(nil), entry...))
	return nil
}

func (a *recordingAppender) count() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.entries)
}

// flakyDeleteStore fails Delete while failDelete is set.
type flakyDeleteStore struct {
	storage.Backend
	failDelete bool
}

func (s *flakyDeleteStore) Delete(ctx context.Context, key string) error {
	if s.failDelete {
		return errors.New("delete failed")
	}
	return s.Backend.Delete(ctx, key)
}

func caCert(serial int64) *x509.Certificate {
	return &x509.Certificate{Raw: []byte{byte(serial)}, SerialNumber: big.NewInt(serial)}
}

// TestRecordCAIssued_NoStoreReturnsAppendError checks that a CA built
// without a revocation store fails a CA issuance whose log append fails,
// instead of panicking on the missing store.
func TestRecordCAIssued_NoStoreReturnsAppendError(t *testing.T) {
	c := &CA{transparencyLog: &recordingAppender{failing: true}}
	var err error
	require.NotPanics(t, func() { err = c.recordCAIssued(context.Background(), caCert(1)) })
	require.Error(t, err)
	require.Contains(t, err.Error(), "log unavailable")
}

// TestFlushDeferredIssuance_RescansForOtherNodesEntries checks that an
// entry another node defers into the shared store after this process found
// the backlog empty is appended once the rescan interval has passed.
func TestFlushDeferredIssuance_RescansForOtherNodesEntries(t *testing.T) {
	ctx := context.Background()
	now := time.Unix(1_800_000_000, 0)
	log := &recordingAppender{}
	store := storage.NewMemory()
	c := &CA{transparencyLog: log, revocationStore: store, clock: func() time.Time { return now }}

	require.NoError(t, c.flushDeferredIssuance(ctx))
	require.Zero(t, log.count())

	// Another node, sharing the store, defers its root's entry.
	other := &CA{transparencyLog: &recordingAppender{failing: true}, revocationStore: store, clock: func() time.Time { return now }}
	require.NoError(t, other.recordCAIssued(ctx, caCert(7)))
	require.Equal(t, 1, deferredIssuanceCount(t, c))

	require.NoError(t, c.flushDeferredIssuance(ctx))
	require.Zero(t, log.count(), "within the rescan interval the empty backlog is trusted")

	now = now.Add(deferredIssuanceRescan)
	require.NoError(t, c.flushDeferredIssuance(ctx))
	require.Equal(t, 1, log.count(), "the other node's entry is appended after the rescan interval")
	require.Zero(t, deferredIssuanceCount(t, c))
}

// TestFlushDeferredIssuance_FailedDeleteDoesNotAppendTwice checks that an
// entry appended whose delete failed is deleted, not appended again, by the
// next flush.
func TestFlushDeferredIssuance_FailedDeleteDoesNotAppendTwice(t *testing.T) {
	ctx := context.Background()
	log := &recordingAppender{failing: true}
	store := &flakyDeleteStore{Backend: storage.NewMemory()}
	c := &CA{transparencyLog: log, revocationStore: store}

	require.NoError(t, c.recordCAIssued(ctx, caCert(1)))
	require.Equal(t, 1, deferredIssuanceCount(t, c))

	log.failing = false
	store.failDelete = true
	require.Error(t, c.FlushTransparencyLog(ctx))
	require.Equal(t, 1, log.count())

	store.failDelete = false
	require.NoError(t, c.FlushTransparencyLog(ctx))
	require.Equal(t, 1, log.count(), "the entry must not be appended twice")
	require.Zero(t, deferredIssuanceCount(t, c))
}

// TestFlushTransparencyLog_DrainsDeferredEntries checks that the entries the
// CA deferred while the log could not append are appended by
// FlushTransparencyLog, without waiting for an issuance.
func TestFlushTransparencyLog_DrainsDeferredEntries(t *testing.T) {
	ctx := context.Background()
	log := &recordingAppender{failing: true}
	c := &CA{transparencyLog: log, revocationStore: storage.NewMemory()}

	require.NoError(t, c.recordCAIssued(ctx, caCert(1)))
	require.NoError(t, c.recordCAIssued(ctx, caCert(2)))
	require.Equal(t, 2, deferredIssuanceCount(t, c))

	log.failing = false
	require.NoError(t, c.FlushTransparencyLog(ctx))
	require.Equal(t, 2, log.count())
	require.Zero(t, deferredIssuanceCount(t, c))
}
