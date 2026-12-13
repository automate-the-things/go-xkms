package leaselock

import (
	"context"
	"errors"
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

// A live holder renews, so it keeps the lock past its TTL.
func TestLock_RenewalKeepsLockPastTTL(t *testing.T) {
	leases := newFakeLeases()
	a, b := New(leases, "p/", 60*time.Millisecond), New(leases, "p/", 60*time.Millisecond)
	held, err := a.Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Unlock(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	if _, err := b.Lock(ctx, "t1"); err == nil {
		t.Fatal("a renewing holder lost its lock")
	}
	if err := held.Check(); err != nil {
		t.Fatalf("Check = %v", err)
	}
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

// Slow but successful confirmations hold the renewal lock across the
// renewer's ticks; each periodic renewal still gets its whole time budget, so
// none reports a false loss.
func TestRenewer_GetsItsBudgetAfterASlowConfirm(t *testing.T) {
	const ttl = 600 * time.Millisecond
	leases := hookLeases{Leases: leaselocktest.New(), renew: func(ctx context.Context) error {
		if ctx.Value(confirmMarker{}) != nil {
			time.Sleep(ttl / 3 * 4 / 5)
			return nil
		}
		// A periodic renewal: the service refuses one whose budget was
		// spent waiting for the lock.
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) < ttl/3*9/10 {
			return errors.New("renewal arrived with its budget spent")
		}
		return nil
	}}
	held, err := New(leases, "p/", ttl).Lock(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = held.Unlock(context.Background()) })
	ctx := context.WithValue(context.Background(), confirmMarker{}, true)
	for end := time.Now().Add(6 * ttl / 3); time.Now().Before(end); {
		if err := held.Confirm(ctx); err != nil {
			t.Fatalf("Confirm = %v", err)
		}
	}
	if err := held.Check(); err != nil {
		t.Fatalf("a renewal after a slow confirmation reported a loss: %v", err)
	}
}

type refusingLeases struct{}

func (refusingLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return nil, &qrdbtransport.CapabilityUnsupportedError{}
}

type failingLeases struct{}

func (failingLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return nil, errors.New("unavailable")
}
