package ca

import (
	"context"
	"errors"
	"math/big"
	"sync"
	"sync/atomic"
	"testing"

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
	require.NoError(t, err)
	close(g.release)
	require.NoError(t, <-done)

	require.Equal(t, []string{tlog.LogRevocation}, g.logs(), "two completers of one pending entry append it once")
	require.ErrorIs(t, c1.Revoke(ctx, serial, 1), ErrAlreadyRevoked)
	require.Len(t, g.logs(), 1)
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
