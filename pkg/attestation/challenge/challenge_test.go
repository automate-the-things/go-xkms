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

package challenge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// memStore is one store shared by every node of a test cluster: its
// conditional writes are atomic, as go-qrdb's are across a cluster.
type memStore struct {
	mu   sync.Mutex
	data map[string][]byte
}

func newMemStore() *memStore { return &memStore{data: map[string][]byte{}} }

func (m *memStore) Get(_ context.Context, key string) ([]byte, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.data[key]
	return bytes.Clone(v), ok, nil
}

func (m *memStore) PutIfAbsent(_ context.Context, key string, value []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.data[key]; ok {
		return false, nil
	}
	m.data[key] = bytes.Clone(value)
	return true, nil
}

func (m *memStore) CompareAndSwap(_ context.Context, key string, expected, next []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.data[key]
	if !ok || !bytes.Equal(cur, expected) {
		return false, nil
	}
	m.data[key] = bytes.Clone(next)
	return true, nil
}

func (m *memStore) CompareAndDelete(_ context.Context, key string, expected []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.data[key]
	if !ok || !bytes.Equal(cur, expected) {
		return false, nil
	}
	delete(m.data, key)
	return true, nil
}

func (m *memStore) List(_ context.Context, prefix string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var keys []string
	for k := range m.data {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// len is how many records the store holds.
func (m *memStore) len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.data)
}

// clock is a settable test clock.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newIssuer(t *testing.T, store Store, opts ...Option) *Issuer {
	t.Helper()
	issuer, err := New(store, opts...)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return issuer
}

// readBarrier holds the first readers of an unused nonce record until
// all of them have read it, so each goes on to its compare-and-swap with
// the unused record in hand.
type readBarrier struct {
	*memStore
	readers int
	release chan struct{}

	mu     sync.Mutex
	unused int
}

func (b *readBarrier) Get(ctx context.Context, key string) ([]byte, bool, error) {
	data, found, err := b.memStore.Get(ctx, key)
	if err != nil || !found || !strings.Contains(key, nonceSegment) {
		return data, found, err
	}
	var rec record
	if json.Unmarshal(data, &rec) != nil || rec.Used {
		return data, found, err
	}
	b.mu.Lock()
	b.unused++
	if b.unused == b.readers {
		close(b.release)
	}
	waits := b.unused <= b.readers
	b.mu.Unlock()
	if waits {
		<-b.release
	}
	return data, found, err
}

func (b *readBarrier) unusedReads() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unused
}

func TestNonce_UsedOnceAcrossTwoNodes(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	nodeA := newIssuer(t, store)
	nodeB := newIssuer(t, store)
	caller := Binding{Caller: "node-1"}

	// Issued on one node, used on the other, refused again on either.
	nonce, err := nodeA.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if len(nonce.Value) != NonceSize {
		t.Fatalf("nonce is %d bytes, want %d", len(nonce.Value), NonceSize)
	}
	used, err := nodeB.Use(ctx, "tenant-a", caller, nonce.Value)
	if err != nil {
		t.Fatalf("Use on the other node: %v", err)
	}
	if !used.IssuedAt.Equal(nonce.IssuedAt) {
		t.Fatalf("IssuedAt = %v, want %v", used.IssuedAt, nonce.IssuedAt)
	}
	for name, node := range map[string]*Issuer{"A": nodeA, "B": nodeB} {
		if _, err := node.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceUsed) {
			t.Fatalf("second Use on node %s: err = %v, want ErrNonceUsed", name, err)
		}
	}

	// Used at the same time on both nodes: both read the unused record
	// before either writes, so one compare-and-swap must lose. Exactly
	// one use succeeds and the other is refused as used.
	barrier := &readBarrier{memStore: store, readers: 2, release: make(chan struct{})}
	racerA := newIssuer(t, barrier)
	racerB := newIssuer(t, barrier)
	// Issued past the barrier: Issue's cleanup reads records too.
	nonce, err = nodeA.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	errs := make(chan error, 2)
	for _, node := range []*Issuer{racerA, racerB} {
		go func() {
			_, err := node.Use(ctx, "tenant-a", caller, nonce.Value)
			errs <- err
		}()
	}
	first, second := <-errs, <-errs
	if barrier.unusedReads() != 2 {
		t.Fatalf("%d readers saw the unused record, want 2", barrier.unusedReads())
	}
	switch {
	case first == nil && errors.Is(second, ErrNonceUsed), second == nil && errors.Is(first, ErrNonceUsed):
	default:
		t.Fatalf("racing uses: errs = %v, %v; want one success and one ErrNonceUsed", first, second)
	}
}

func TestNonce_OnlyForItsCaller(t *testing.T) {
	ctx := context.Background()
	issuer := newIssuer(t, newMemStore())
	owner := Binding{Caller: "node-1", Resource: "key-1"}

	nonce, err := issuer.Issue(ctx, "tenant-a", owner)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	refused := []struct {
		name    string
		tenant  string
		binding Binding
		value   []byte
	}{
		{"another caller", "tenant-a", Binding{Caller: "node-2", Resource: "key-1"}, nonce.Value},
		{"another resource", "tenant-a", Binding{Caller: "node-1", Resource: "key-2"}, nonce.Value},
		{"no resource", "tenant-a", Binding{Caller: "node-1"}, nonce.Value},
		{"another tenant", "tenant-b", owner, nonce.Value},
		{"a nonce never issued", "tenant-a", owner, bytes.Repeat([]byte{7}, NonceSize)},
	}
	for _, tc := range refused {
		_, err := issuer.Use(ctx, tc.tenant, tc.binding, tc.value)
		// A foreign caller learns nothing: the refusal is the one an
		// unknown nonce gets.
		if !errors.Is(err, ErrUnknownNonce) {
			t.Fatalf("%s: err = %v, want ErrUnknownNonce", tc.name, err)
		}
	}
	// The refusals did not spend the nonce.
	if _, err := issuer.Use(ctx, "tenant-a", owner, nonce.Value); err != nil {
		t.Fatalf("Use by its caller: %v", err)
	}

	if _, err := issuer.Issue(ctx, "tenant-a", Binding{}); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("Issue without a caller: err = %v, want ErrInvalidBinding", err)
	}
	if _, err := issuer.Issue(ctx, "tenant/a", owner); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("Issue with a bad tenant: err = %v, want ErrInvalidTenant", err)
	}
}

func TestNonce_Expires(t *testing.T) {
	ctx := context.Background()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	const lifetime = 30 * time.Second
	issuer := newIssuer(t, newMemStore(), WithLifetime(lifetime), WithClock(clk.Now))
	caller := Binding{Caller: "node-1"}

	nonce, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if got := nonce.ExpiresAt.Sub(nonce.IssuedAt); got != lifetime {
		t.Fatalf("lifetime = %v, want %v", got, lifetime)
	}
	clk.Advance(lifetime)
	if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceExpired) {
		t.Fatalf("Use at expiry: err = %v, want ErrNonceExpired", err)
	}

	fresh, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	clk.Advance(lifetime - time.Nanosecond)
	if _, err := issuer.Use(ctx, "tenant-a", caller, fresh.Value); err != nil {
		t.Fatalf("Use just before expiry: %v", err)
	}

	if _, err := New(newMemStore(), WithLifetime(0)); !errors.Is(err, ErrConfig) {
		t.Fatalf("New with no lifetime: err = %v, want ErrConfig", err)
	}
	if _, err := New(nil); !errors.Is(err, ErrConfig) {
		t.Fatalf("New without a store: err = %v, want ErrConfig", err)
	}
}

// longStore lists a long, fixed run of expired records and counts the
// removals in each of the equal parts of the listing.
type longStore struct {
	*memStore
	keys    []string
	expired []byte
	removed []int
}

func (l *longStore) List(context.Context, string) ([]string, error) { return l.keys, nil }

func (l *longStore) Get(context.Context, string) ([]byte, bool, error) { return l.expired, true, nil }

func (l *longStore) CompareAndDelete(_ context.Context, key string, _ []byte) (bool, error) {
	position, err := strconv.Atoi(key[strings.LastIndex(key, "/")+1:])
	if err != nil {
		return false, err
	}
	l.removed[position*len(l.removed)/len(l.keys)]++
	return true, nil
}

// The cleanup of Issue reaches every part of a listing longer than 65,536
// records.
func TestIssue_ReclaimsEveryPosition(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	expired, err := json.Marshal(record{Binding: Binding{Caller: "node-1"}, IssuedAt: now.Add(-time.Hour), ExpiresAt: now.Add(-time.Minute)})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	store := &longStore{memStore: newMemStore(), keys: make([]string, 2<<16), expired: expired, removed: make([]int, 16)}
	for n := range store.keys {
		store.keys[n] = fmt.Sprintf("tenant-a%s%064d", nonceSegment, n)
	}
	issuer := newIssuer(t, store, WithClock(func() time.Time { return now }))
	// The chance that 400 random starts miss one of 16 parts is below 1e-9.
	const issues = 400
	for range issues {
		if _, err := issuer.Issue(context.Background(), "tenant-a", Binding{Caller: "node-1"}); err != nil {
			t.Fatalf("Issue: %v", err)
		}
	}
	total := 0
	for _, n := range store.removed {
		total += n
	}
	if total != issues*sweepPerIssue {
		t.Fatalf("%d issues removed %d records, want %d", issues, total, issues*sweepPerIssue)
	}
	if slices.Contains(store.removed, 0) {
		t.Fatalf("removals in each sixteenth of the listing = %v, want some in every one", store.removed)
	}
}

// The longest lifetime does not wrap into an expiry in the past.
func TestIssue_LongestLifetimeDoesNotWrap(t *testing.T) {
	ctx := context.Background()
	const lifetime = time.Duration(math.MaxInt64)
	issuer, store, clk := slowStoreIssuer(t, lifetime)
	store.afterPut = func() { clk.Advance(time.Second) }
	activated := clk.Now()
	nonce := mustIssue(t, issuer)
	if want := activated.Add(lifetime); !nonce.ExpiresAt.Equal(want) || !nonce.ExpiresAt.After(clk.Now()) {
		t.Fatalf("a nonce activated at %v expires at %v, want %v", activated, nonce.ExpiresAt, want)
	}
	if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != 0 {
		t.Fatalf("Sweep = (%d, %v), want (0, nil)", removed, err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", Binding{Caller: "node-1"}, nonce.Value); err != nil {
		t.Fatalf("Use: %v", err)
	}
}

// A record that a pass read just before its expiry, and that expired while
// the pass was at work on the others, is removed too.
func TestSweep_RemovesARecordThatExpiresDuringThePass(t *testing.T) {
	const left = time.Second
	// Listed in this order: the record about to expire, one that lives on,
	// and two that are not a nonce with an expiry.
	seed := func(t *testing.T, store *faultyStore, now time.Time) {
		t.Helper()
		for n, rec := range []any{
			record{Binding: Binding{Caller: "node-1"}, IssuedAt: now, ExpiresAt: now.Add(left)},
			record{Binding: Binding{Caller: "node-1"}, IssuedAt: now, ExpiresAt: now.Add(time.Hour)},
			record{Binding: Binding{Caller: "node-1"}, IssuedAt: now},
			"not a record",
		} {
			data, err := json.Marshal(rec)
			if err != nil {
				t.Fatalf("Marshal: %v", err)
			}
			key := nonceKey("tenant-a", bytes.Repeat([]byte{byte(n)}, NonceSize))
			if _, err := store.PutIfAbsent(context.Background(), key, data); err != nil {
				t.Fatalf("seed: %v", err)
			}
		}
	}
	for _, tc := range []struct {
		name string
		// slow is how long the second read of the first pass takes.
		slow time.Duration
		// cancel cancels the context during the last read of the first pass.
		cancel        bool
		removed, stay int
		want          error
	}{
		{"it expires as the pass ends", left, false, 1, 3, nil},
		{"it is still valid as the pass ends", left - time.Nanosecond, false, 0, 4, nil},
		{"the context is cancelled meanwhile", left, true, 0, 4, context.Canceled},
		{"the context is cancelled and nothing expired", 0, true, 0, 4, context.Canceled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, store, clk := slowStoreIssuer(t, DefaultLifetime)
			seed(t, store, clk.Now())
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reads := 0
			store.duringGet = func() {
				reads++
				if reads == 2 {
					clk.Advance(tc.slow)
				}
				if reads == 4 && tc.cancel {
					cancel()
				}
			}
			if removed, err := issuer.Sweep(ctx, "tenant-a"); !errors.Is(err, tc.want) || removed != tc.removed {
				t.Fatalf("Sweep = (%d, %v), want (%d, %v)", removed, err, tc.removed, tc.want)
			}
			if n := store.len(); n != tc.stay {
				t.Fatalf("%d records remain, want %d", n, tc.stay)
			}
		})
	}
}
