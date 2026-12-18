// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package enclaveprovider

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// overlapSealer wraps a sealer that is not safe for concurrent use and
// records whether two calls into it ever overlapped.
type overlapSealer struct {
	types.Sealer
	inFlight atomic.Int32
	overlap  atomic.Bool
}

func (s *overlapSealer) enter() func() {
	if s.inFlight.Add(1) > 1 {
		s.overlap.Store(true)
	}
	// Widen the window so overlapping callers are seen reliably.
	time.Sleep(time.Millisecond)
	return func() { s.inFlight.Add(-1) }
}

func (s *overlapSealer) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	defer s.enter()()
	return s.Sealer.Seal(ctx, data, opts)
}

func (s *overlapSealer) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	defer s.enter()()
	return s.Sealer.Unseal(ctx, sealed, opts)
}

func TestKeyProtector_SerialisesSealerCalls(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := &overlapSealer{Sealer: sb}
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)

	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			key := make([]byte, enclave.RootKeyBytes)
			for i := range key {
				key[i] = byte(i)
			}
			blob, err := p.Protect(context.Background(), key)
			if err != nil {
				errc <- err
				return
			}
			dst := make([]byte, enclave.RootKeyBytes)
			if err := p.Unprotect(context.Background(), blob, dst); err != nil {
				errc <- err
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		require.NoError(t, err)
	}
	require.False(t, s.overlap.Load(), "calls into the sealer overlapped")
}

func TestRootUnsealer_SerialisesSealerCalls(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := &overlapSealer{Sealer: sb}
	sealedRoot, err := ProvisionRoot(context.Background(), s, attrs)
	require.NoError(t, err)
	u, err := NewRootUnsealer(s, attrs, sealedRoot)
	require.NoError(t, err)

	var wg sync.WaitGroup
	errc := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			dst := make([]byte, enclave.RootKeyBytes)
			if err := u.UnsealRoot(context.Background(), dst); err != nil {
				errc <- err
			}
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		require.NoError(t, err)
	}
	require.False(t, s.overlap.Load(), "calls into the sealer overlapped")
}

// gateSealer holds the first call into it until release is closed, so a
// second caller queues behind a slow backend call.
type gateSealer struct {
	types.Sealer
	hold    atomic.Bool
	entered chan struct{}
	release chan struct{}
	calls   atomic.Int32
}

func newGateSealer(sb types.Sealer) *gateSealer {
	return &gateSealer{Sealer: sb, entered: make(chan struct{}, 1), release: make(chan struct{})}
}

func (s *gateSealer) gate() {
	s.calls.Add(1)
	if s.hold.CompareAndSwap(true, false) {
		s.entered <- struct{}{}
		<-s.release
	}
}

func (s *gateSealer) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	s.gate()
	return s.Sealer.Seal(ctx, data, opts)
}

func (s *gateSealer) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	s.gate()
	return s.Sealer.Unseal(ctx, sealed, opts)
}

// waitingCtx signals waiting the first time a caller asks for its Done
// channel. In this package only sealBox.acquire does, while it waits for the
// sealer slot, so the signal tells the test the caller is queued and its
// context is still live.
type waitingCtx struct {
	context.Context
	once    sync.Once
	waiting chan struct{}
}

func (c *waitingCtx) Done() <-chan struct{} {
	c.once.Do(func() { close(c.waiting) })
	return c.Context.Done()
}

// queuedCallHonoursContext holds one call inside the sealer, starts call with
// a live context, waits until call is queued for the sealer slot, then
// cancels the context and requires call to return the cancellation while
// still queued, without reaching the sealer. The first call stays inside
// the sealer until the assertions are done.
// queuedCallDeadline is how long a queued call's context lives in the
// deadline tests; the call queues for the sealer well within it.
const queuedCallDeadline = 500 * time.Millisecond

func queuedCallHonoursContext(t *testing.T, s *gateSealer, first func(), call func(context.Context) error, lead error, expire bool) {
	t.Helper()
	s.hold.Store(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		first()
	}()
	<-s.entered
	defer func() {
		close(s.release)
		<-done
	}()
	before := s.calls.Load()

	var (
		inner    context.Context
		cancel   context.CancelFunc
		deadline time.Time
	)
	if expire {
		deadline = time.Now().Add(queuedCallDeadline)
		inner, cancel = context.WithDeadline(context.Background(), deadline)
	} else {
		inner, cancel = context.WithCancel(context.Background())
	}
	defer cancel()
	ctx := &waitingCtx{Context: inner, waiting: make(chan struct{})}
	errc := make(chan error, 1)
	go func() { errc <- call(ctx) }()
	select {
	case <-ctx.waiting:
	case err := <-errc:
		t.Fatalf("call returned before it queued for the sealer: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("call never queued for the sealer slot")
	}
	select {
	case err := <-errc:
		t.Fatalf("queued call returned with a live context: %v", err)
	default:
	}
	want := context.DeadlineExceeded
	if !expire {
		want = context.Canceled
		cancel()
	}
	select {
	case err := <-errc:
		require.ErrorIs(t, err, want)
		require.ErrorIs(t, err, lead)
		if expire {
			require.False(t, time.Now().Before(deadline), "queued call returned before its deadline")
		}
	case <-time.After(queuedCallDeadline + 5*time.Second):
		t.Fatal("queued call did not return when its context ended")
	}
	require.Equal(t, before, s.calls.Load(), "queued call reached the sealer")
}

func TestKeyProtector_Protect_QueuedCallHonoursContext(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	queuedCallHonoursContext(t, s,
		func() { _, _ = p.Protect(context.Background(), key) },
		func(ctx context.Context) error { _, err := p.Protect(ctx, key); return err },
		ErrProtectFailed, false)
}

func TestKeyProtector_Unprotect_QueuedCallHonoursContext(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	blob, err := p.Protect(context.Background(), key)
	require.NoError(t, err)
	queuedCallHonoursContext(t, s,
		func() { _ = p.Unprotect(context.Background(), blob, make([]byte, enclave.RootKeyBytes)) },
		func(ctx context.Context) error { return p.Unprotect(ctx, blob, make([]byte, enclave.RootKeyBytes)) },
		ErrUnprotectFailed, false)
}

func TestKeyProtector_Protect_QueuedCallReturnsAtDeadline(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	queuedCallHonoursContext(t, s,
		func() { _, _ = p.Protect(context.Background(), key) },
		func(ctx context.Context) error { _, err := p.Protect(ctx, key); return err },
		ErrProtectFailed, true)
}

func TestKeyProtector_Unprotect_QueuedCallReturnsAtDeadline(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	blob, err := p.Protect(context.Background(), key)
	require.NoError(t, err)
	queuedCallHonoursContext(t, s,
		func() { _ = p.Unprotect(context.Background(), blob, make([]byte, enclave.RootKeyBytes)) },
		func(ctx context.Context) error { return p.Unprotect(ctx, blob, make([]byte, enclave.RootKeyBytes)) },
		ErrUnprotectFailed, true)
}

// endsWhileWaitingCtx is live until a caller asks for its Done channel and
// cancelled from then on, though Done never closes: the context ends while
// the caller waits for the sealer slot, after the slot is already free, so
// the caller takes the slot and must then see its context has ended.
type endsWhileWaitingCtx struct {
	context.Context
	waited atomic.Bool
	cause  error
}

func (c *endsWhileWaitingCtx) Done() <-chan struct{} {
	c.waited.Store(true)
	return c.Context.Done()
}

func (c *endsWhileWaitingCtx) Err() error {
	if c.waited.Load() {
		return c.cause
	}
	return nil
}

// slotTakenAfterContextEnded runs call with a context that ends while call
// waits for a free sealer slot, and requires call to return the
// cancellation without reaching the sealer and to free the slot, so a later
// call with a live context reaches the sealer.
func slotTakenAfterContextEnded(t *testing.T, s *gateSealer, call func(context.Context) error, lead, cause error) {
	t.Helper()
	before := s.calls.Load()
	ctx := &endsWhileWaitingCtx{Context: context.Background(), cause: cause}
	err := call(ctx)
	require.True(t, ctx.waited.Load(), "call never waited for the sealer slot")
	require.ErrorIs(t, err, cause)
	require.ErrorIs(t, err, lead)
	require.Equal(t, before, s.calls.Load(), "call with an ended context reached the sealer")

	live, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	require.NoError(t, call(live), "a later call did not get the sealer slot")
	require.Equal(t, before+1, s.calls.Load())
}

func TestKeyProtector_Protect_ContextEndsAsSlotFrees(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	slotTakenAfterContextEnded(t, s,
		func(ctx context.Context) error { _, err := p.Protect(ctx, key); return err },
		ErrProtectFailed, context.Canceled)
}

func TestKeyProtector_Unprotect_ContextEndsAsSlotFrees(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	blob, err := p.Protect(context.Background(), key)
	require.NoError(t, err)
	slotTakenAfterContextEnded(t, s,
		func(ctx context.Context) error { return p.Unprotect(ctx, blob, make([]byte, enclave.RootKeyBytes)) },
		ErrUnprotectFailed, context.Canceled)
}

func TestKeyProtector_Protect_DeadlinePassesAsSlotFrees(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	slotTakenAfterContextEnded(t, s,
		func(ctx context.Context) error { _, err := p.Protect(ctx, key); return err },
		ErrProtectFailed, context.DeadlineExceeded)
}

func TestKeyProtector_Unprotect_DeadlinePassesAsSlotFrees(t *testing.T) {
	sb, attrs := newSoftwareSealer(t)
	s := newGateSealer(sb)
	p, err := NewKeyProtector(s, attrs)
	require.NoError(t, err)
	key := make([]byte, enclave.RootKeyBytes)
	blob, err := p.Protect(context.Background(), key)
	require.NoError(t, err)
	slotTakenAfterContextEnded(t, s,
		func(ctx context.Context) error { return p.Unprotect(ctx, blob, make([]byte, enclave.RootKeyBytes)) },
		ErrUnprotectFailed, context.DeadlineExceeded)
}
