package ca

import (
	"context"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// gatedTlog holds its first append until release is closed and records every append.
type gatedTlog struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	release chan struct{}
	rec     tlogRecorder
}

func newGatedTlog() *gatedTlog {
	return &gatedTlog{entered: make(chan struct{}), release: make(chan struct{})}
}

func (g *gatedTlog) Append(ctx context.Context, log string, entry []byte) error {
	g.mu.Lock()
	g.calls++
	first := g.calls == 1
	g.mu.Unlock()
	if first {
		close(g.entered)
		<-g.release
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rec.Append(ctx, log, entry)
}

func (g *gatedTlog) logs() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.rec.logs...)
}

// pendingRevocation signs a certificate on c and revokes it while the log is down,
// leaving its revocation record log-pending.
func pendingRevocation(t *testing.T, c *CA, fl *flakyTlog, cn string) *big.Int {
	t.Helper()
	cert, err := c.SignCSR(context.Background(), tlogCSR(t, cn), &SignOptions{TenantID: "acme"})
	require.NoError(t, err)
	fl.down = true
	var ae *tlog.AppendError
	require.ErrorAs(t, c.Revoke(context.Background(), cert.SerialNumber, 1), &ae)
	fl.down = false
	return cert.SerialNumber
}

func TestTlogHook_PendingRevocationLogHasOneCompleter(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemory()
	fl := &flakyTlog{}
	c1 := newTlogHookCAStore(t, fl, store)
	c2 := newTlogHookCAStore(t, fl, store)
	serial := pendingRevocation(t, c1, fl, "race.example.com")

	g := newGatedTlog()
	c1.transparencyLog = g
	c2.transparencyLog = g

	done := make(chan error, 1)
	go func() {
		_, err := c1.completeRevocationLog(ctx, serial)
		done <- err
	}()
	<-g.entered
	_, err := c2.completeRevocationLog(ctx, serial)
	require.ErrorIs(t, err, ErrRevocationLogPending)
	close(g.release)
	require.NoError(t, <-done)

	require.Equal(t, []string{tlog.LogRevocation}, g.logs(), "two completers of one pending entry append it once")
	require.ErrorIs(t, c1.Revoke(ctx, serial, 1), ErrAlreadyRevoked)
	require.Len(t, g.logs(), 1)
}


// TestTlogHook_SlowRevocationLogAppendKeepsItsClaim checks that a claim whose
// append runs past the lease is renewed: another completer finds it live
// after the first lease would have lapsed, and the entry is appended once.
func TestTlogHook_SlowRevocationLogAppendKeepsItsClaim(t *testing.T) {
	lease := revocationLogClaimLease
	revocationLogClaimLease = 150 * time.Millisecond
	t.Cleanup(func() { revocationLogClaimLease = lease })

	ctx := context.Background()
	store := storage.NewMemory()
	fl := &flakyTlog{}
	c1 := newTlogHookCAStore(t, fl, store)
	c2 := newTlogHookCAStore(t, fl, store)
	serial := pendingRevocation(t, c1, fl, "slow.example.com")

	g := newGatedTlog()
	c1.transparencyLog = g
	c2.transparencyLog = g

	done := make(chan error, 1)
	go func() {
		_, err := c1.completeRevocationLog(ctx, serial)
		done <- err
	}()
	<-g.entered
	time.Sleep(3 * revocationLogClaimLease)
	_, err := c2.completeRevocationLog(ctx, serial)
	require.ErrorIs(t, err, ErrRevocationLogPending, "the renewed claim is still live")
	close(g.release)
	require.NoError(t, <-done)

	require.Equal(t, []string{tlog.LogRevocation}, g.logs(), "the slow append is the only one")
	completed, err := c2.completeRevocationLog(ctx, serial)
	require.NoError(t, err)
	require.False(t, completed, "nothing is pending any more")
	require.Len(t, g.logs(), 1)
}

// TestTlogHook_RevokeRetryWithAnotherReasonIsAlreadyRevoked checks that a
// Revoke that completes an earlier revocation's pending log entry succeeds
// only for the reason that revocation stored; another reason reports
// ErrAlreadyRevoked.
func TestTlogHook_RevokeRetryWithAnotherReasonIsAlreadyRevoked(t *testing.T) {
	ctx := context.Background()
	fl := &flakyTlog{}
	c := newTlogHookCAStore(t, fl, storage.NewMemory())
	serial := pendingRevocation(t, c, fl, "reason.example.com")

	require.ErrorIs(t, c.Revoke(ctx, serial, 4), ErrAlreadyRevoked)

	other := pendingRevocation(t, c, fl, "same-reason.example.com")
	require.NoError(t, c.Revoke(ctx, other, 1), "a retry with the stored reason completes it")
}

var errStoreDown = errors.New("store down")

// writeFailStore fails every write while fail is set.
type writeFailStore struct {
	storage.Backend
	fail atomic.Bool
}

func (s *writeFailStore) Put(ctx context.Context, key string, value []byte) error {
	if s.fail.Load() {
		return errStoreDown
	}
	return s.Backend.Put(ctx, key, value)
}

func (s *writeFailStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	if s.fail.Load() {
		return false, nil, errStoreDown
	}
	return s.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, next)
}

// hookTlog records appends while up and runs after once an append succeeds.
type hookTlog struct {
	flakyTlog
	after func()
}

func (h *hookTlog) Append(ctx context.Context, log string, entry []byte) error {
	if err := h.flakyTlog.Append(ctx, log, entry); err != nil {
		return err
	}
	if h.after != nil {
		h.after()
	}
	return nil
}

func TestTlogHook_RetryAfterFailedClearDoesNotAppendTwice(t *testing.T) {
	ctx := context.Background()
	store := &writeFailStore{Backend: storage.NewMemory()}
	h := &hookTlog{}
	c := newTlogHookCAStore(t, h, store)
	serial := pendingRevocation(t, c, &h.flakyTlog, "clear.example.com")
	h.rec.logs, h.rec.entries = nil, nil

	h.after = func() { store.fail.Store(true) }
	require.ErrorIs(t, c.Revoke(ctx, serial, 1), errStoreDown, "the append succeeds and clearing the flag fails")
	store.fail.Store(false)
	h.after = nil

	require.NoError(t, c.Revoke(ctx, serial, 1))
	require.ErrorIs(t, c.Revoke(ctx, serial, 1), ErrAlreadyRevoked)
	require.Equal(t, []string{tlog.LogRevocation}, h.rec.logs, "a retry after a failed clear appends nothing again")
}

// crashTlog fails its first append and takes the store down with it, so the claim stays persisted.
type crashTlog struct {
	store   *writeFailStore
	crashed bool
	rec     tlogRecorder
}

func (c *crashTlog) Append(ctx context.Context, log string, entry []byte) error {
	if !c.crashed {
		c.crashed = true
		c.store.fail.Store(true)
		return errors.New("claimer crashed")
	}
	return c.rec.Append(ctx, log, entry)
}

func TestTlogHook_CrashedClaimerIsRecoveredAfterItsLease(t *testing.T) {
	ctx := context.Background()
	store := &writeFailStore{Backend: storage.NewMemory()}
	fl := &flakyTlog{}
	c := newTlogHookCAStore(t, fl, store)
	serial := pendingRevocation(t, c, fl, "crash.example.com")

	base := time.Now()
	c.clock = func() time.Time { return base }
	ct := &crashTlog{store: store}
	c.transparencyLog = ct
	require.Error(t, c.Revoke(ctx, serial, 1), "the claim is persisted and neither append nor release completes")
	store.fail.Store(false)

	other := newTlogHookCAStore(t, ct, store)
	ct.rec.logs, ct.rec.entries = nil, nil
	other.clock = func() time.Time { return base }
	require.ErrorIs(t, other.Revoke(ctx, serial, 1), ErrRevocationLogPending, "a live claim is left to its owner")
	require.Empty(t, ct.rec.logs)

	other.clock = func() time.Time { return base.Add(time.Hour) }
	require.NoError(t, other.Revoke(ctx, serial, 1))
	require.Equal(t, []string{tlog.LogRevocation}, ct.rec.logs, "an expired claim is taken over and appended")
	require.ErrorIs(t, other.Revoke(ctx, serial, 1), ErrAlreadyRevoked)
	require.Len(t, ct.rec.logs, 1)
}

// failingGatedTlog holds its first append until release is closed, then fails it; later appends are recorded.
type failingGatedTlog struct {
	mu      sync.Mutex
	calls   int
	entered chan struct{}
	release chan struct{}
	rec     tlogRecorder
}

func (g *failingGatedTlog) Append(ctx context.Context, log string, entry []byte) error {
	g.mu.Lock()
	g.calls++
	first := g.calls == 1
	g.mu.Unlock()
	if first {
		close(g.entered)
		<-g.release
		return errors.New("append failed")
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.rec.Append(ctx, log, entry)
}

func TestTlogHook_FailedAppendAfterConcurrentRetryKeepsTheEntryPending(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemory()
	fl := &flakyTlog{}
	c1 := newTlogHookCAStore(t, fl, store)
	c2 := newTlogHookCAStore(t, fl, store)
	serial := pendingRevocation(t, c1, fl, "blocked.example.com")

	g := &failingGatedTlog{entered: make(chan struct{}), release: make(chan struct{})}
	c1.transparencyLog = g
	c2.transparencyLog = g

	done := make(chan error, 1)
	go func() {
		_, err := c1.completeRevocationLog(ctx, serial)
		done <- err
	}()
	<-g.entered
	_, err := c2.completeRevocationLog(ctx, serial)
	require.ErrorIs(t, err, ErrRevocationLogPending)
	close(g.release)
	require.Error(t, <-done)

	require.NoError(t, c2.Revoke(ctx, serial, 1), "the entry is still pending and a retry appends it")
	require.Equal(t, []string{tlog.LogRevocation}, g.rec.logs)
	require.ErrorIs(t, c1.Revoke(ctx, serial, 1), ErrAlreadyRevoked)
	require.Len(t, g.rec.logs, 1)
}
