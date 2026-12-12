// Package leaselocktest is an in-memory lease table with go-qrdb's
// AcquireLease semantics, for tests of code that locks through
// internal/leaselock.
package leaselocktest

import (
	"context"
	"errors"
	"sync"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// Leases is a lease table shared by every Locker given it, as go-qrdb's
// coordinator is shared by every node of a cluster. A held key is refused
// with qrdbsdk.LeaseHeldError until its lease is released or expires.
type Leases struct {
	mu       sync.Mutex
	held     map[string]*lease
	renewErr error
	acquired map[string]int
}

// New returns an empty lease table.
func New() *Leases {
	return &Leases{held: map[string]*lease{}, acquired: map[string]int{}}
}

// AcquireLease grants key for ttl unless a live lease holds it.
func (f *Leases) AcquireLease(_ context.Context, key string, ttl time.Duration) (qrdbsdk.Lease, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.held[key]; ok && !cur.expired() {
		return nil, &qrdbsdk.LeaseHeldError{Key: key}
	}
	l := &lease{f: f, key: key, ttl: ttl, deadline: time.Now().Add(ttl), done: make(chan struct{})}
	f.held[key] = l
	f.acquired[key]++
	go l.watch()
	return l, nil
}

// Kill makes key's holder stop renewing, as if its process had ended: the
// lease expires on its TTL and another holder can take it.
func (f *Leases) Kill(key string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if l, ok := f.held[key]; ok {
		l.dead = true
	}
}

// Held reports whether a live lease holds key.
func (f *Leases) Held(key string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	l, ok := f.held[key]
	return ok && !l.expired()
}

// Acquired returns how many times key was granted.
func (f *Leases) Acquired(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.acquired[key]
}

// FailRenewals makes every renewal return err (nil restores them).
func (f *Leases) FailRenewals(err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.renewErr = err
}

type lease struct {
	f        *Leases
	key      string
	ttl      time.Duration
	deadline time.Time
	dead     bool
	done     chan struct{}
	once     sync.Once
}

func (l *lease) expired() bool { return time.Now().After(l.deadline) }

func (l *lease) watch() {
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

func (l *lease) Key() string { return l.key }

func (l *lease) Renew(context.Context) error {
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

func (l *lease) Release(context.Context) error {
	l.f.mu.Lock()
	if l.f.held[l.key] == l {
		delete(l.f.held, l.key)
	}
	l.f.mu.Unlock()
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *lease) Done() <-chan struct{} { return l.done }
