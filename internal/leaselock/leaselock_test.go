package leaselock

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// fakeLeases is an in-memory lease table with go-qrdb's AcquireLease
// semantics: a held key is refused with LeaseHeldError, and a lease whose
// holder stops renewing expires after its TTL.
type fakeLeases struct {
	mu       sync.Mutex
	held     map[string]*fakeLease
	renewErr error
}

func newFakeLeases() *fakeLeases { return &fakeLeases{held: map[string]*fakeLease{}} }

func (f *fakeLeases) AcquireLease(_ context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.held[key]; ok && !cur.expired() {
		return nil, &qrdbsdk.LeaseHeldError{Key: key}
	}
	l := &fakeLease{f: f, key: key, ttl: ttl, deadline: time.Now().Add(ttl), done: make(chan struct{})}
	f.held[key] = l
	go l.watch()
	return l, nil
}

// kill makes key's holder stop renewing, as if its process had ended.
func (f *fakeLeases) kill(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.held[key]; ok {
		l.dead = true
	}
}

type fakeLease struct {
	f        *fakeLeases
	key      string
	ttl      time.Duration
	deadline time.Time
	dead     bool
	done     chan struct{}
	once     sync.Once
}

func (l *fakeLease) expired() bool { return time.Now().After(l.deadline) }

func (l *fakeLease) watch() {
	for {
		l.f.mu.Lock()
		expired := l.expired()
		l.f.mu.Unlock()
		if expired {
			l.once.Do(func() { close(l.done) })
			return
		}
		select {
		case <-l.done:
			return
		case <-time.After(5 * time.Millisecond):
		}
	}
}

func (l *fakeLease) Key() string { return l.key }

func (l *fakeLease) Renew(context.Context) error {
	l.f.mu.Lock()
	defer l.f.mu.Unlock()
	if l.f.renewErr != nil {
		return l.f.renewErr
	}
	if l.expired() {
		return errors.New("lease lost")
	}
	if !l.dead {
		l.deadline = time.Now().Add(l.ttl)
	}
	return nil
}

func (l *fakeLease) Release(context.Context) error {
	l.f.mu.Lock()
	if l.f.held[l.key] == l {
		delete(l.f.held, l.key)
	}
	l.f.mu.Unlock()
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *fakeLease) Done() <-chan struct{} { return l.done }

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
	leases.kill(a.Key("t1"))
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
	leases.mu.Lock()
	leases.renewErr = errors.New("partitioned")
	leases.mu.Unlock()
	err = held.Hold(context.Background(), func(ctx context.Context) error {
		<-ctx.Done()
		return ctx.Err()
	})
	if !errors.Is(err, ErrLost) {
		t.Fatalf("Hold = %v, want ErrLost", err)
	}
	_ = held.Unlock(context.Background())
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

type refusingLeases struct{}

func (refusingLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return nil, &qrdbtransport.CapabilityUnsupportedError{}
}

type failingLeases struct{}

func (failingLeases) AcquireLease(context.Context, string, time.Duration) (qrdbsdk.Lease, error) {
	return nil, errors.New("unavailable")
}
