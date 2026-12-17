// Package leaselock is go-xkms's one cluster lock: a named lock held as a
// go-qrdb TTL lease (qrdbsdk.Coordinator.AcquireLease) and kept alive by
// renewal while its holder runs. A holder that stops (its process ended, its
// host was lost) stops renewing, so the lease expires and the next contender
// takes the lock: no holder identity is recorded and no liveness is probed.
//
// Within one process the lock is also a context-aware mutex, so passes of the
// same process queue without polling the lease. When the node has no lease
// service (no go-qrdb coordinator, or one that refuses the lease family), the
// process mutex is the whole lock: such a node shares no storage that another
// node could write. The fallback is logged once per Locker. A clustered node
// wraps its lease service with Require, so its locks fail closed instead.
package leaselock

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	qrdbembedded "github.com/jeremyhahn/go-qrdb/sdk/go/transport/embedded"
)

// ErrLost reports that a held lock's lease expired or could not be renewed:
// another holder may have taken the lock since.
var ErrLost = errors.New("leaselock: lease lost")

// Leases acquires go-qrdb TTL leases (qrdbsdk.Coordinator satisfies it).
type Leases interface {
	AcquireLease(ctx context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error)
}

// DefaultTTL is the lease TTL when New is given none. A holder renews at a
// third of it.
const DefaultTTL = 30 * time.Second

// releaseTimeout bounds Unlock's lease release.
const releaseTimeout = 10 * time.Second

// retry is how long a contender waits between acquire attempts.
var retry = 50 * time.Millisecond

// Locker hands out locks named under one prefix.
type Locker struct {
	leases     Leases
	prefix     string
	ttl        time.Duration
	standalone atomic.Bool

	mu    sync.Mutex
	local map[string]*localLock
}

type localLock struct {
	sem  chan struct{}
	refs int
}

// New returns a Locker whose lease keys are prefix followed by a hash of the
// lock name. A nil leases makes it process-local; a ttl <= 0 is DefaultTTL.
func New(leases Leases, prefix string, ttl time.Duration) *Locker {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	l := &Locker{leases: leases, prefix: prefix, ttl: ttl, local: make(map[string]*localLock)}
	if leases == nil {
		l.standalone.Store(true)
	}
	return l
}

// Shared reports whether the Locker holds its locks as cluster leases, not
// only as process mutexes.
func (l *Locker) Shared() bool { return !l.standalone.Load() }

// Key returns the lease key of the lock named name.
func (l *Locker) Key(name string) string {
	sum := sha256.Sum256([]byte(name))
	return l.prefix + hex.EncodeToString(sum[:16])
}

// Lock waits until it holds the lock named name, or ctx ends. The caller
// must Unlock the returned Held.
func (l *Locker) Lock(ctx context.Context, name string) (*Held, error) {
	release, err := l.lockLocal(ctx, name)
	if err != nil {
		return nil, err
	}
	h := &Held{release: release, ttl: l.ttl, lost: make(chan struct{}), stop: make(chan struct{}), done: make(chan struct{}), renewSem: make(chan struct{}, 1)}
	lease, err := l.acquire(ctx, l.Key(name))
	if err != nil {
		release()
		return nil, fmt.Errorf("leaselock: lock %q: %w", name, err)
	}
	if lease == nil {
		close(h.done)
		return h, nil
	}
	h.lease = lease
	// The renewal outlives ctx, which may end with the request that took the
	// lock, but keeps its values; Unlock cancels it, an in-flight renewal too.
	renewCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	h.cancelRenew = cancel
	go h.renew(renewCtx, l.ttl)
	return h, nil
}

func (l *Locker) acquire(ctx context.Context, key string) (qrdbsdk.Lease, error) {
	for {
		if l.standalone.Load() {
			return nil, nil
		}
		lease, err := l.leases.AcquireLease(ctx, key, l.ttl)
		if err == nil {
			return lease, nil
		}
		if Refused(err) {
			if !l.standalone.Swap(true) {
				slog.Warn("leaselock: the node offers no lease service; locks are process-local from now on",
					"prefix", l.prefix, "error", err)
			}
			return nil, nil
		}
		var held *qrdbsdk.LeaseHeldError
		if !errors.As(err, &held) {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(retry):
		}
	}
}

func (l *Locker) lockLocal(ctx context.Context, name string) (func(), error) {
	l.mu.Lock()
	m, ok := l.local[name]
	if !ok {
		m = &localLock{sem: make(chan struct{}, 1)}
		l.local[name] = m
	}
	m.refs++
	l.mu.Unlock()
	drop := func() {
		l.mu.Lock()
		m.refs--
		if m.refs == 0 {
			delete(l.local, name)
		}
		l.mu.Unlock()
	}
	select {
	case m.sem <- struct{}{}:
	case <-ctx.Done():
		drop()
		return nil, ctx.Err()
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			<-m.sem
			drop()
		})
	}, nil
}

// Refused reports whether err says the node offers no lease service: a
// transport without the lease capability, or an embedded node built without
// a LeaseServicer.
func Refused(err error) bool {
	var unsupported *qrdbtransport.CapabilityUnsupportedError
	if errors.As(err, &unsupported) {
		return true
	}
	var missing *qrdbembedded.NilServiceError
	return errors.As(err, &missing) && missing.Service == "LeaseServicer"
}

// ErrNoLeaseService reports a lease service that a Require'd Leases needs
// and the node does not offer: the lock fails closed rather than falling back
// to a process mutex.
var ErrNoLeaseService = errors.New("leaselock: the node offers no lease service, and a cluster lock needs one")

// Require returns leases with a refused lease service (see Refused) turned
// into ErrNoLeaseService, so a Locker over it fails closed instead of
// degrading to a process mutex. A clustered node wraps its lease service so:
// a process mutex there would let a peer hold the same lock at once. A nil
// leases is returned as nil; the caller decides what a node without one does.
func Require(leases Leases) Leases {
	if leases == nil {
		return nil
	}
	return requiredLeases{leases: leases}
}

type requiredLeases struct{ leases Leases }

func (r requiredLeases) AcquireLease(ctx context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	lease, err := r.leases.AcquireLease(ctx, key, ttl)
	if err != nil && Refused(err) {
		// %v, not %w: the refusal must no longer read as Refused.
		return nil, fmt.Errorf("%w: %v", ErrNoLeaseService, err)
	}
	return lease, err
}

// CallContext derives the context a lease call runs on, such as an embedded
// go-qrdb node's ServiceContext, which makes the call the node's own.
type CallContext func(context.Context) (context.Context, error)

// Bound returns leases with every call (acquire, renew, release) run on the
// context bind derives. A nil bind returns leases unchanged.
func Bound(leases Leases, bind CallContext) Leases {
	if leases == nil || bind == nil {
		return leases
	}
	return boundLeases{leases: leases, bind: bind}
}

type boundLeases struct {
	leases Leases
	bind   CallContext
}

func (b boundLeases) AcquireLease(ctx context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	callCtx, err := b.bind(ctx)
	if err != nil {
		return nil, err
	}
	lease, err := b.leases.AcquireLease(callCtx, key, ttl)
	if err != nil {
		return nil, err
	}
	return boundLease{Lease: lease, bind: b.bind}, nil
}

type boundLease struct {
	qrdbsdk.Lease
	bind CallContext
}

func (l boundLease) Renew(ctx context.Context) error {
	callCtx, err := l.bind(ctx)
	if err != nil {
		return err
	}
	return l.Lease.Renew(callCtx)
}

func (l boundLease) Release(ctx context.Context) error {
	callCtx, err := l.bind(ctx)
	if err != nil {
		return err
	}
	return l.Lease.Release(callCtx)
}

// Held is a held lock.
type Held struct {
	lease    qrdbsdk.Lease
	release  func()
	lost     chan struct{}
	lostOnce sync.Once
	stop     chan struct{}
	stopOnce sync.Once
	done     chan struct{}
	// cancelRenew cancels the renewer's context; nil when there is no lease.
	cancelRenew context.CancelFunc
	// ttl is the lease's TTL; a renewal call gets ttl/3 to complete.
	ttl time.Duration
	// renewSem serialises renewals, the renewer's and Confirm's, with the
	// loss check before each and the loss each failure records. It is a
	// semaphore, not a mutex, so a renewal waiting for it ends with its ctx.
	renewSem chan struct{}
}

func (h *Held) markLost() { h.lostOnce.Do(func() { close(h.lost) }) }

func (h *Held) renew(ctx context.Context, ttl time.Duration) {
	defer close(h.done)
	defer h.cancelRenew()
	ticker := time.NewTicker(ttl / 3)
	defer ticker.Stop()
	for {
		select {
		case <-h.stop:
			return
		case <-ctx.Done():
			return
		case <-h.lease.Done():
			h.markLost()
			return
		case <-ticker.C:
			if h.renewOnce(ctx) != nil {
				return
			}
		}
	}
}

// Lost is closed once the lease is lost.
func (h *Held) Lost() <-chan struct{} { return h.lost }

// Check returns ErrLost once the lease is lost.
func (h *Held) Check() error {
	select {
	case <-h.lost:
		return ErrLost
	default:
		return nil
	}
}

// Confirm asks the lease service whether the lease is still held, by
// renewing it now, and returns ErrLost if it is not. Check reports only what
// the renewer has seen so far, which trails an expiry by up to a renewal
// interval; a holder about to act on a long step it ran under the lock
// confirms first. A process-local lock is always held.
func (h *Held) Confirm(ctx context.Context) error {
	if h.lease == nil {
		return h.Check()
	}
	return h.renewOnce(ctx)
}

// renewOnce renews the lease once. Holding renewSem it checks for a recorded
// loss, renews, and records a failed renewal as a loss, so no renewal
// succeeds after another recorded a loss. The call gets ttl/3, timed from
// when it holds the lock: a renewal that waited for another keeps its whole
// budget, and a lease service that never answers cannot hold the lock, or a
// caller without a deadline, past it. A renewal ended by ctx itself, while
// it waits for renewSem or during the call, returns ctx's error and records
// no loss. A renewal the service accepted still returns ErrLost if a loss
// was recorded or the lease ended meanwhile.
func (h *Held) renewOnce(ctx context.Context) error {
	select {
	case h.renewSem <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-h.renewSem }()
	if err := h.lostNow(); err != nil {
		return err
	}
	callCtx, cancel := context.WithTimeout(ctx, h.ttl/3)
	defer cancel()
	if err := h.lease.Renew(callCtx); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		h.markLost()
		return errors.Join(ErrLost, err)
	}
	// The lease may have ended, and the renewer recorded it, while the
	// accepted renewal was on its way back: a renewal never reports a lease
	// held once a loss is seen.
	return h.lostNow()
}

// lostNow returns ErrLost if a loss is recorded or the lease has ended,
// recording the latter.
func (h *Held) lostNow() error {
	if err := h.Check(); err != nil {
		return err
	}
	select {
	case <-h.lease.Done():
		h.markLost()
		return ErrLost
	default:
		return nil
	}
}

// Hold runs fn under a context that ends if the lease is lost, and returns
// ErrLost (joined with fn's error) when it was lost before fn returned. It
// confirms the lease with the lease service (see Confirm) before fn runs, so
// a lease that expired before the renewer noticed never runs fn.
func (h *Held) Hold(ctx context.Context, fn func(context.Context) error) error {
	if err := h.Confirm(ctx); err != nil {
		return err
	}
	fnCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-h.lost:
			cancel()
		case <-fnCtx.Done():
		}
	}()
	err := fn(fnCtx)
	if lostErr := h.Check(); lostErr != nil {
		return errors.Join(lostErr, err)
	}
	return err
}

// Unlock stops renewal, releases the lease and the process mutex. It is
// idempotent; a release the lease service refuses leaves the lease to expire
// on its TTL and is returned.
func (h *Held) Unlock(ctx context.Context) error {
	var err error
	h.stopOnce.Do(func() {
		close(h.stop)
		if h.cancelRenew != nil {
			h.cancelRenew()
		}
		<-h.done
		defer h.release()
		if h.lease == nil || h.Check() != nil {
			return
		}
		releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), releaseTimeout)
		defer cancel()
		err = h.lease.Release(releaseCtx)
	})
	return err
}
