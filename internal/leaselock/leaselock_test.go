package leaselock

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/internal/leaselock/leaselocktest"
)

func newFakeLeases() *leaselocktest.Leases { return leaselocktest.New() }

func TestLock_ExcludesAcrossLockers(t *testing.T) {
	leases := newFakeLeases()
	a, b := New(leases, "p/", time.Second), New(leases, "p/", time.Second)
	held, err := a.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := b.Lock(ctx, "t1"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("second node Lock = %v, want deadline exceeded while held", err)
	}
	if err := held.Unlock(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, err := b.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatalf("Lock after release: %v", err)
	}
	_ = got.Unlock(context.Background())
}

// A holder whose process ended stops renewing: its lease expires and the
// next contender takes the lock with no operator step.
func TestLock_DeadHolderExpiresAndIsTakenOver(t *testing.T) {
	leases := newFakeLeases()
	a, b := New(leases, "p/", 90*time.Millisecond), New(leases, "p/", 90*time.Millisecond)
	if _, err := a.Lock(context.Background(), "t1"); err != nil {
		t.Fatal(err)
	}
	leases.Kill(a.Key("t1"))
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	held, err := b.Lock(ctx, "t1")
	if err != nil {
		t.Fatalf("take over after holder died: %v", err)
	}
	_ = held.Unlock(context.Background())
}

// A live holder renews, so it keeps the lock past its TTL. The leases expire
// on a clock the test moves, and only after it saw the holder renew at the
// current time, so a renewer the scheduler delays cannot lose the lock.
func TestLock_RenewalKeepsLockPastTTL(t *testing.T) {
	const ttl = 60 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The contender gives up once the lease service refused it.
	leases := &clockLeases{renewals: make(chan time.Duration, 16), refused: cancel}
	a, b := New(leases, "p/", ttl), New(leases, "p/", ttl)
	held, err := a.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Unlock(context.Background()) }()
	for i := 0; i < 6; i++ { // three TTLs in all
		now := leases.advance(ttl / 2)
		timeout := time.After(10 * time.Second)
		for renewed := time.Duration(-1); renewed != now; {
			select {
			case renewed = <-leases.renewals:
			case <-timeout:
				t.Fatalf("the holder did not renew its lease at %v", now)
			}
		}
	}
	if _, err := b.Lock(ctx, "t1"); !errors.Is(err, context.Canceled) {
		t.Fatalf("contender Lock = %v, want it refused while the holder renews", err)
	}
	if err := held.Check(); err != nil {
		t.Fatalf("Check = %v", err)
	}
}

// clockLeases grants one lease at a time, which expires on a clock only
// advance moves. renewals receives the clock time of each accepted renewal;
// refused runs when a held lease refuses an acquire.
type clockLeases struct {
	renewals chan time.Duration
	refused  func()

	mu       sync.Mutex
	now      time.Duration
	deadline time.Duration
	holder   *ctlLease
}

// advance moves the clock by d, ends a lease that expired by then, and
// returns the new time.
func (c *clockLeases) advance(d time.Duration) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now += d
	if c.holder != nil && c.now >= c.deadline {
		close(c.holder.done)
		c.holder = nil
	}
	return c.now
}

func (c *clockLeases) AcquireLease(_ context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.holder != nil {
		c.refused()
		return nil, &qrdbsdk.LeaseHeldError{Key: key}
	}
	var lease *ctlLease
	lease = newCtlLease(func(context.Context) error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.holder != lease {
			return errors.New("lease lost")
		}
		c.deadline = c.now + ttl
		select {
		case c.renewals <- c.now:
		default:
		}
		return nil
	})
	c.holder, c.deadline = lease, c.now+ttl
	return lease, nil
}

func TestHold_LostLeaseCancelsAndReports(t *testing.T) {
	leases := newFakeLeases()
	l := New(leases, "p/", 60*time.Millisecond)
	held, err := l.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	ran := false
	err = held.Hold(context.Background(), func(ctx context.Context) error {
		ran = true
		// The lease is lost only once fn runs, so the cancellation under
		// test is the one of an in-flight callback.
		leases.FailRenewals(errors.New("partitioned"))
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(10 * time.Second):
			return errors.New("the callback context was not canceled on a lost lease")
		}
	})
	if !ran {
		t.Fatal("Hold did not run fn on a held lease")
	}
	if !errors.Is(err, ErrLost) || !errors.Is(err, context.Canceled) {
		t.Fatalf("Hold = %v, want ErrLost joined with the canceled callback", err)
	}
}

func TestLock_StandaloneIsProcessMutex(t *testing.T) {
	for name, l := range map[string]*Locker{
		"nil leases": New(nil, "p/", 0),
		"refused":    New(refusingLeases{}, "p/", 0),
	} {
		t.Run(name, func(t *testing.T) {
			held, err := l.Lock(context.Background(), "t1")
			if err != nil {
				t.Fatal(err)
			}
			if l.Shared() {
				t.Fatal("Shared() with no lease service")
			}
			ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			defer cancel()
			if _, err := l.Lock(ctx, "t1"); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("second Lock = %v, want wait on the process mutex", err)
			}
			other, err := l.Lock(context.Background(), "t2")
			if err != nil {
				t.Fatalf("other name: %v", err)
			}
			_ = other.Unlock(context.Background())
			_ = held.Unlock(context.Background())
			_ = held.Unlock(context.Background())
			again, err := l.Lock(context.Background(), "t1")
			if err != nil {
				t.Fatal(err)
			}
			_ = again.Unlock(context.Background())
		})
	}
}

// A clustered node's lock fails closed when the lease service is refused: a
// process mutex would let a peer run the same critical section at once.
func TestRequire_RefusedLeaseServiceFailsClosed(t *testing.T) {
	l := New(Require(refusingLeases{}), "p/", 0)
	if _, err := l.Lock(context.Background(), "t1"); !errors.Is(err, ErrNoLeaseService) {
		t.Fatalf("Lock = %v, want ErrNoLeaseService", err)
	}
	if !l.Shared() {
		t.Fatal("a required lease service degraded the Locker to a process mutex")
	}
	if _, err := l.Lock(context.Background(), "t1"); !errors.Is(err, ErrNoLeaseService) {
		t.Fatalf("second Lock = %v, want ErrNoLeaseService again", err)
	}
	if Require(nil) != nil {
		t.Fatal("Require(nil) must stay nil, so the caller decides")
	}
	held, err := New(Require(newFakeLeases()), "p/", time.Second).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatalf("Lock over a working required lease service: %v", err)
	}
	_ = held.Unlock(context.Background())
}

func TestLock_AcquireErrorIsReturned(t *testing.T) {
	l := New(failingLeases{}, "p/", 0)
	if _, err := l.Lock(context.Background(), "t1"); err == nil {
		t.Fatal("Lock succeeded over a failing lease service")
	}
	// The process mutex was released with the failure.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := l.Lock(ctx, "t1"); errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("process mutex leaked by a failed Lock")
	}
}

type boundMarker struct{}

// markingLeases refuses any call whose context bind did not mark. A non-zero
// hold grants the inner lease for that long whatever TTL the Locker asks, so
// a renewer the scheduler delays cannot lose it on the wall clock; renewals,
// when set, receives each renewal's verdict.
type markingLeases struct {
	*leaselocktest.Leases
	hold     time.Duration
	renewals chan error
}

func marked(ctx context.Context) error {
	if ctx.Value(boundMarker{}) == nil {
		return errors.New("unauthenticated")
	}
	return nil
}

func (m markingLeases) AcquireLease(ctx context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	if err := marked(ctx); err != nil {
		return nil, err
	}
	if m.hold > 0 {
		ttl = m.hold
	}
	lease, err := m.Leases.AcquireLease(ctx, key, ttl)
	if err != nil {
		return nil, err
	}
	return markingLease{Lease: lease, renewals: m.renewals}, nil
}

type markingLease struct {
	qrdbsdk.Lease
	renewals chan error
}

func (l markingLease) Renew(ctx context.Context) error {
	err := marked(ctx)
	if l.renewals != nil {
		select {
		case l.renewals <- err:
		default:
		}
	}
	if err != nil {
		return err
	}
	return l.Lease.Renew(ctx)
}

func (l markingLease) Release(ctx context.Context) error {
	if err := marked(ctx); err != nil {
		return err
	}
	return l.Lease.Release(ctx)
}

func TestBound_EveryLeaseCallRunsOnTheBoundContext(t *testing.T) {
	inner := leaselocktest.New()
	bind := func(ctx context.Context) (context.Context, error) {
		return context.WithValue(ctx, boundMarker{}, true), nil
	}
	renewals := make(chan error, 16)
	marking := markingLeases{Leases: inner, hold: time.Hour, renewals: renewals}
	l := New(Bound(marking, bind), "p/", 30*time.Millisecond)
	held, err := l.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		select {
		case err := <-renewals:
			if err != nil {
				t.Fatalf("renewal on an unbound context: %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("renewal %d never ran", i+1)
		}
	}
	if err := held.Check(); err != nil {
		t.Fatalf("lease lost after bound renewals: %v", err)
	}
	if err := held.Unlock(context.Background()); err != nil {
		t.Fatalf("release on an unbound context: %v", err)
	}
	if inner.Held(l.Key("t1")) {
		t.Fatal("the lease was not released")
	}
	if _, err := New(markingLeases{Leases: inner}, "p/", 0).Lock(context.Background(), "t2"); err == nil {
		t.Fatal("an unbound acquire was admitted")
	}
}

// The lease service drops a lease before the renewer's next tick: Check still
// reads held, Confirm asks the service and reports the loss, and Check
// agrees from then on.
func TestConfirm_SeesALossTheRenewerHasNotYet(t *testing.T) {
	inner := leaselocktest.New()
	l := New(inner, "p/", time.Hour)
	held, err := l.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	if err := held.Confirm(context.Background()); err != nil {
		t.Fatalf("a live lease was not confirmed: %v", err)
	}
	inner.FailRenewals(errors.New("lease lost"))
	if err := held.Check(); err != nil {
		t.Fatalf("the renewer cannot have seen the loss yet: %v", err)
	}
	if err := held.Confirm(context.Background()); !errors.Is(err, ErrLost) {
		t.Fatalf("Confirm = %v, want ErrLost", err)
	}
	if err := held.Check(); !errors.Is(err, ErrLost) {
		t.Fatalf("Check after a failed Confirm = %v, want ErrLost", err)
	}
}

// A process-local lock has no lease to lose.
func TestConfirm_StandaloneIsAlwaysHeld(t *testing.T) {
	held, err := New(nil, "p/", time.Hour).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Unlock(context.Background()) }()
	if err := held.Confirm(context.Background()); err != nil {
		t.Fatalf("Confirm on a process-local lock = %v", err)
	}
}

// Hold never runs fn on a lease the service no longer grants, even before
// the renewer has seen the loss.
func TestHold_ConfirmsBeforeRunning(t *testing.T) {
	inner := leaselocktest.New()
	held, err := New(inner, "p/", time.Hour).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	inner.FailRenewals(errors.New("lease lost"))
	ran := false
	err = held.Hold(context.Background(), func(context.Context) error {
		ran = true
		return nil
	})
	if !errors.Is(err, ErrLost) {
		t.Fatalf("Hold = %v, want ErrLost", err)
	}
	if ran {
		t.Fatal("Hold ran fn on a lost lease")
	}
}

// hookLeases runs renew before each renewal of a lease it grants; a non-nil
// result is returned instead of renewing.
type hookLeases struct {
	*leaselocktest.Leases
	renew func(ctx context.Context) error
}

func (h hookLeases) AcquireLease(ctx context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	lease, err := h.Leases.AcquireLease(ctx, key, ttl)
	if err != nil {
		return nil, err
	}
	return hookLease{Lease: lease, renew: h.renew}, nil
}

type hookLease struct {
	qrdbsdk.Lease
	renew func(ctx context.Context) error
}

func (l hookLease) Renew(ctx context.Context) error {
	if err := l.renew(ctx); err != nil {
		return err
	}
	return l.Lease.Renew(ctx)
}

type confirmMarker struct{}

// A periodic renewal fails while Confirm waits for it: Confirm reports the
// loss the renewer recorded, even though its own renewal would succeed.
func TestConfirm_ReportsALossRecordedWhileItWaited(t *testing.T) {
	entered, gate := make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	leases := hookLeases{Leases: leaselocktest.New(), renew: func(context.Context) error {
		if calls.Add(1) == 1 {
			close(entered)
			<-gate
			return errors.New("transient")
		}
		return nil
	}}
	held, err := New(leases, "p/", 300*time.Millisecond).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the renewer never renewed")
	}
	result := make(chan error, 1)
	go func() { result <- held.Confirm(context.Background()) }()
	time.Sleep(50 * time.Millisecond) // Confirm now waits for the renewer
	close(gate)
	select {
	case err := <-result:
		if !errors.Is(err, ErrLost) {
			t.Fatalf("Confirm = %v after the renewer recorded a loss, want ErrLost", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Confirm did not return")
	}
}

// A lease service that answers only on cancellation cannot hold Confirm past
// a lease-relative bound, even when the caller sets no deadline.
func TestConfirm_IsBoundedWithoutACallerDeadline(t *testing.T) {
	release := make(chan struct{})
	var stall atomic.Bool
	leases := hookLeases{Leases: leaselocktest.New(), renew: func(ctx context.Context) error {
		if !stall.Load() {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-release:
			return errors.New("released")
		}
	}}
	held, err := New(leases, "p/", 300*time.Millisecond).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	// Registered after Unlock, so it runs first: a stalled renewal must end
	// before Unlock waits for the renewer.
	t.Cleanup(func() { close(release) })
	stall.Store(true)
	result := make(chan error, 1)
	go func() { result <- held.Confirm(context.Background()) }()
	select {
	case err := <-result:
		if !errors.Is(err, ErrLost) {
			t.Fatalf("Confirm = %v on an unanswered renewal, want ErrLost", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("Confirm blocked on a renewal the lease service never answered")
	}
}

// A slow but successful confirmation holds the renewal lock across the
// renewer's tick; the periodic renewal that waited behind it still gets its
// whole time budget, timed from when it took the lock.
func TestRenewer_GetsItsBudgetAfterASlowConfirm(t *testing.T) {
	const ttl = 300 * time.Millisecond
	confirmIn, confirmGate := make(chan struct{}), make(chan struct{})
	var releasedAt atomic.Pointer[time.Time]
	type periodic struct{ deadline time.Time }
	renewed := make(chan periodic, 1)
	lease := newCtlLease(func(ctx context.Context) error {
		if ctx.Value(confirmMarker{}) != nil {
			close(confirmIn)
			<-confirmGate
			return nil
		}
		// A periodic renewal: report the first one after the confirmation
		// let go of the lock, which is the one that waited behind it.
		if releasedAt.Load() == nil {
			return nil
		}
		dl, _ := ctx.Deadline()
		select {
		case renewed <- periodic{deadline: dl}:
		default:
		}
		return nil
	})
	held, err := New(ctlLeases{lease: lease}, "p/", ttl).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	result := make(chan error, 1)
	go func() { result <- held.Confirm(context.WithValue(context.Background(), confirmMarker{}, true)) }()
	<-confirmIn
	// Hold the confirmation for two renewal intervals, so a periodic renewal
	// is due, and waits, while it holds the lock.
	time.Sleep(2 * ttl / 3)
	now := time.Now()
	releasedAt.Store(&now)
	close(confirmGate)
	if err := <-result; err != nil {
		t.Fatalf("Confirm = %v", err)
	}
	select {
	case got := <-renewed:
		// Its budget is timed from when it took the lock, which is after the
		// confirmation released it, not from when it began to wait.
		if want := now.Add(ttl / 3); got.deadline.Before(want) {
			t.Fatalf("the periodic renewal that waited had its deadline %v before the confirmation ended, want a full budget from then (>= %v)",
				got.deadline.Sub(now), ttl/3)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no periodic renewal ran after the confirmation")
	}
	if err := held.Check(); err != nil {
		t.Fatalf("a renewal after a slow confirmation reported a loss: %v", err)
	}
}

// The renewer runs on a context of its own: the ctx Lock was given ending
// (its request done) does not stop renewal, and Unlock cancels the renewal
// context, a renewal in flight included.
func TestRenewer_OutlivesTheLockContextAndEndsOnUnlock(t *testing.T) {
	var stall atomic.Bool
	renewed := make(chan struct{}, 16)
	stalled := make(chan struct{})
	ended := make(chan error, 1)
	leases := hookLeases{Leases: leaselocktest.New(), renew: func(ctx context.Context) error {
		if !stall.Load() {
			renewed <- struct{}{}
			return nil
		}
		close(stalled)
		<-ctx.Done()
		ended <- ctx.Err()
		return ctx.Err()
	}}
	lockCtx, cancelLock := context.WithCancel(context.Background())
	held, err := New(leases, "p/", 3*time.Second).Lock(lockCtx, "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	cancelLock()
	for i := 0; i < 2; i++ {
		select {
		case <-renewed:
		case <-time.After(10 * time.Second):
			t.Fatalf("renewal %d never ran after the Lock ctx ended", i+1)
		}
	}
	if err := held.Check(); err != nil {
		t.Fatalf("lease lost after the Lock ctx ended: %v", err)
	}
	stall.Store(true)
	select {
	case <-stalled:
	case <-time.After(10 * time.Second):
		t.Fatal("the renewer never renewed")
	}
	if err := held.Unlock(context.Background()); err != nil {
		t.Fatalf("Unlock = %v", err)
	}
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the in-flight renewal ended with %v, want context.Canceled", err)
		}
	default:
		t.Fatal("Unlock returned before the in-flight renewal ended")
	}
}

// The lease service accepts Confirm's renewal, then the lease ends and the
// renewer records the loss before Confirm returns: Confirm reports ErrLost.
func TestConfirm_ReportsALossRecordedAfterItsRenewal(t *testing.T) {
	var lease *ctlLease
	var held *Held
	lease = newCtlLease(func(ctx context.Context) error {
		if ctx.Value(confirmMarker{}) == nil {
			return nil
		}
		// The service accepted the renewal; before the answer is back the
		// lease ends and the renewer records the loss.
		close(lease.done)
		select {
		case <-held.Lost():
		case <-time.After(10 * time.Second):
			t.Error("the renewer never recorded the ended lease")
		}
		return nil
	})
	var err error
	held, err = New(ctlLeases{lease: lease}, "p/", time.Hour).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	if err := held.Confirm(context.WithValue(context.Background(), confirmMarker{}, true)); !errors.Is(err, ErrLost) {
		t.Fatalf("Confirm = %v after the renewer recorded a loss, want ErrLost", err)
	}
}

// A confirmation waiting behind an in-flight periodic renewal ends with its
// ctx, without waiting for that renewal, and records no loss.
func TestConfirm_CanceledWhileWaitingForARenewal(t *testing.T) {
	entered, gate := make(chan struct{}), make(chan struct{})
	var once atomic.Bool
	lease := newCtlLease(func(ctx context.Context) error {
		if ctx.Value(confirmMarker{}) != nil {
			return nil
		}
		if once.CompareAndSwap(false, true) {
			close(entered)
			<-gate // a periodic renewal the service does not answer
		}
		return nil
	})
	held, err := New(ctlLeases{lease: lease}, "p/", 300*time.Millisecond).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	t.Cleanup(func() { close(gate) }) // runs before Unlock
	select {
	case <-entered:
	case <-time.After(10 * time.Second):
		t.Fatal("the renewer never renewed")
	}
	ctx, cancel := context.WithCancel(context.WithValue(context.Background(), confirmMarker{}, true))
	result := make(chan error, 1)
	go func() { result <- held.Confirm(ctx) }()
	time.Sleep(20 * time.Millisecond) // Confirm now waits for the renewal
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Confirm = %v, want context.Canceled", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a canceled Confirm stayed blocked behind the in-flight renewal")
	}
	if err := held.Check(); err != nil {
		t.Fatalf("a canceled confirmation recorded a loss: %v", err)
	}
}

// ctlLeases grants one test-controlled lease: its renewals run renew, and
// it ends only when the test closes done.
type ctlLeases struct{ lease *ctlLease }

func (c ctlLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return c.lease, nil
}

type ctlLease struct {
	renew func(ctx context.Context) error
	done  chan struct{}
}

func newCtlLease(renew func(ctx context.Context) error) *ctlLease {
	return &ctlLease{renew: renew, done: make(chan struct{})}
}

func (l *ctlLease) Key() string                     { return "ctl" }
func (l *ctlLease) Renew(ctx context.Context) error { return l.renew(ctx) }
func (l *ctlLease) Release(context.Context) error   { return nil }
func (l *ctlLease) Done() <-chan struct{}           { return l.done }

type refusingLeases struct{}

func (refusingLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return nil, &qrdbtransport.CapabilityUnsupportedError{}
}

type failingLeases struct{}

func (failingLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return nil, errors.New("unavailable")
}
