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
	"reflect"
	"testing"
	"testing/synctest"
	"time"
	"unsafe"
)

var errStore = errors.New("store unavailable")

// faultyStore wraps memStore and fails or refuses the operations a test
// names.
type faultyStore struct {
	*memStore
	getErr     error
	putErr     error
	putRefused bool
	casErr     error
	listErr    error
	delErr     error
	// casRefused and delRefused refuse the write without a reason.
	casRefused bool
	delRefused bool
	// duringGet runs before a read, as a store that is slow to answer.
	duringGet func()
	// afterPut runs once a new record is stored and before the store
	// answers.
	afterPut func()
	// duringCAS runs before the swap is applied, as a store that stalls
	// in the write.
	duringCAS func()
	// afterCASErr is returned for a swap that was applied, as a store whose
	// answer is lost.
	afterCASErr error
	// beforeDelete runs before the delete is applied, as another node that
	// writes between the sweep's read and its delete.
	beforeDelete func(key string)
	// honorContext refuses a read or swap whose context is done, as a
	// networked store does.
	honorContext bool
}

func (f *faultyStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if f.duringGet != nil {
		f.duringGet()
	}
	if f.getErr != nil {
		return nil, false, f.getErr
	}
	if f.honorContext && ctx.Err() != nil {
		return nil, false, ctx.Err()
	}
	return f.memStore.Get(ctx, key)
}

func (f *faultyStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if f.putErr != nil {
		return false, f.putErr
	}
	if f.putRefused {
		return false, nil
	}
	stored, err := f.memStore.PutIfAbsent(ctx, key, value)
	if f.afterPut != nil {
		f.afterPut()
	}
	return stored, err
}

func (f *faultyStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	if f.casErr != nil {
		return false, f.casErr
	}
	if f.duringCAS != nil {
		f.duringCAS()
	}
	if f.honorContext && ctx.Err() != nil {
		return false, ctx.Err()
	}
	if f.casRefused {
		return false, nil
	}
	swapped, err := f.memStore.CompareAndSwap(ctx, key, expected, next)
	if f.afterCASErr != nil {
		return false, f.afterCASErr
	}
	return swapped, err
}

func (f *faultyStore) List(ctx context.Context, prefix string) ([]string, error) {
	if f.listErr != nil {
		return nil, f.listErr
	}
	return f.memStore.List(ctx, prefix)
}

func (f *faultyStore) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if f.delErr != nil {
		return false, f.delErr
	}
	if f.beforeDelete != nil {
		f.beforeDelete(key)
	}
	if f.delRefused {
		return false, nil
	}
	return f.memStore.CompareAndDelete(ctx, key, expected)
}

func TestNonce_IssueRefusedWhenNotStored(t *testing.T) {
	ctx := context.Background()
	caller := Binding{Caller: "node-1"}

	store := &faultyStore{memStore: newMemStore(), putErr: errStore}
	if _, err := newIssuer(t, store).Issue(ctx, "tenant-a", caller); !errors.Is(err, errStore) {
		t.Fatalf("Issue with a failing store: err = %v, want the store's error", err)
	}

	store = &faultyStore{memStore: newMemStore(), putRefused: true}
	nonce, err := newIssuer(t, store).Issue(ctx, "tenant-a", caller)
	if err == nil || nonce != nil {
		t.Fatalf("Issue whose nonce was not stored: nonce = %v, err = %v; want a refusal", nonce, err)
	}
}

func TestNonce_UseRefusedOnStoreFaults(t *testing.T) {
	ctx := context.Background()
	caller := Binding{Caller: "node-1"}

	t.Run("read fails", func(t *testing.T) {
		store := &faultyStore{memStore: newMemStore()}
		issuer := newIssuer(t, store)
		nonce, err := issuer.Issue(ctx, "tenant-a", caller)
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		store.getErr = errStore
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, errStore) {
			t.Fatalf("Use: err = %v, want the store's error", err)
		}
	})

	t.Run("marking used fails", func(t *testing.T) {
		store := &faultyStore{memStore: newMemStore()}
		issuer := newIssuer(t, store)
		nonce, err := issuer.Issue(ctx, "tenant-a", caller)
		if err != nil {
			t.Fatalf("Issue: %v", err)
		}
		store.casErr = errStore
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, errStore) {
			t.Fatalf("Use: err = %v, want the store's error", err)
		}
		// The use was not recorded, so it was not granted either; once
		// the store recovers the nonce can be used.
		store.casErr = nil
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); err != nil {
			t.Fatalf("Use after the store recovered: %v", err)
		}
	})

	t.Run("stored record does not decode", func(t *testing.T) {
		store := newMemStore()
		issuer := newIssuer(t, store)
		value := bytes.Repeat([]byte{1}, NonceSize)
		if _, err := store.PutIfAbsent(ctx, nonceKey("tenant-a", value), []byte("not json")); err != nil {
			t.Fatalf("seed: %v", err)
		}
		_, err := issuer.Use(ctx, "tenant-a", caller, value)
		if err == nil || errors.Is(err, ErrUnknownNonce) {
			t.Fatalf("Use of an undecodable record: err = %v, want a decode error", err)
		}
	})
}

func TestNonce_UseRefusesMalformedInput(t *testing.T) {
	ctx := context.Background()
	issuer := newIssuer(t, newMemStore())
	caller := Binding{Caller: "node-1"}
	nonce, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value[:NonceSize-1]); !errors.Is(err, ErrUnknownNonce) {
		t.Fatalf("Use of a short nonce: err = %v, want ErrUnknownNonce", err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", caller, nil); !errors.Is(err, ErrUnknownNonce) {
		t.Fatalf("Use of no nonce: err = %v, want ErrUnknownNonce", err)
	}
	if _, err := issuer.Use(ctx, "..", caller, nonce.Value); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("Use with a bad tenant: err = %v, want ErrInvalidTenant", err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", Binding{}, nonce.Value); !errors.Is(err, ErrInvalidBinding) {
		t.Fatalf("Use without a caller: err = %v, want ErrInvalidBinding", err)
	}
	// None of the refusals spent the nonce.
	if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); err != nil {
		t.Fatalf("Use by its caller: %v", err)
	}
}

func TestNonce_BindingRoundTripsExactly(t *testing.T) {
	ctx := context.Background()
	store := newMemStore()
	issuer := newIssuer(t, store)

	// A binding JSON escapes, with characters outside ASCII, is stored
	// and matched as the very string it was issued for.
	accepted := Binding{Caller: "spiffe://ex.test/n\u00f6de<1>&\u2028", Resource: "key \"\\ \U0001F511"}
	nonce, err := issuer.Issue(ctx, "tenant-a", accepted)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	data, found, err := store.Get(ctx, nonceKey("tenant-a", nonce.Value))
	if err != nil || !found {
		t.Fatalf("stored record: found = %v, err = %v", found, err)
	}
	var rec record
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if rec.Binding != accepted {
		t.Fatalf("stored binding = %+v, want %+v", rec.Binding, accepted)
	}
	if _, err := issuer.Use(ctx, "tenant-a", accepted, nonce.Value); err != nil {
		t.Fatalf("Use with the issued binding: %v", err)
	}

	// Invalid UTF-8 would be stored as U+FFFD: it is refused, on Issue
	// and on Use.
	for name, b := range map[string]Binding{
		"caller":   {Caller: "node-\xff"},
		"resource": {Caller: "node-1", Resource: "key-\xc3"},
	} {
		if _, err := issuer.Issue(ctx, "tenant-a", b); !errors.Is(err, ErrInvalidBinding) {
			t.Fatalf("Issue with invalid UTF-8 in the %s: err = %v, want ErrInvalidBinding", name, err)
		}
		if _, err := issuer.Use(ctx, "tenant-a", b, nonce.Value); !errors.Is(err, ErrInvalidBinding) {
			t.Fatalf("Use with invalid UTF-8 in the %s: err = %v, want ErrInvalidBinding", name, err)
		}
	}
}

func TestNonce_WriteCompletingAfterExpiryIsRefused(t *testing.T) {
	ctx := context.Background()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	const lifetime = 30 * time.Second
	store := &faultyStore{memStore: newMemStore()}
	issuer := newIssuer(t, store, WithLifetime(lifetime), WithClock(clk.Now))
	caller := Binding{Caller: "node-1"}

	nonce, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	// The write starts a nanosecond before the expiry and the store
	// stalls past it.
	clk.Advance(lifetime - time.Nanosecond)
	store.duringCAS = func() { clk.Advance(time.Second) }
	if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceExpired) {
		t.Fatalf("Use whose write completed after expiry: err = %v, want ErrNonceExpired", err)
	}
	store.duringCAS = nil
	if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); err == nil {
		t.Fatal("the nonce was accepted after its expiry")
	}

	// A write that completes in the lifetime is accepted.
	fresh, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	store.duringCAS = func() { clk.Advance(lifetime - 2*time.Nanosecond) }
	if _, err := issuer.Use(ctx, "tenant-a", caller, fresh.Value); err != nil {
		t.Fatalf("Use whose write completed in the lifetime: %v", err)
	}
}

func TestNonce_ExpiredRecordsAreReclaimed(t *testing.T) {
	ctx := context.Background()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	const lifetime = 30 * time.Second
	store := newMemStore()
	issuer := newIssuer(t, store, WithLifetime(lifetime), WithClock(clk.Now))
	caller := Binding{Caller: "node-1"}

	// One nonce is used, two are never presented, one in another tenant.
	used, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", caller, used.Value); err != nil {
		t.Fatalf("Use: %v", err)
	}
	for _, tenant := range []string{"tenant-a", "tenant-a", "tenant-b"} {
		if _, err := issuer.Issue(ctx, tenant, caller); err != nil {
			t.Fatalf("Issue: %v", err)
		}
	}
	// Nothing is removed before it expires.
	if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != 0 {
		t.Fatalf("Sweep before expiry = (%d, %v), want (0, nil)", removed, err)
	}
	clk.Advance(lifetime)
	live, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	if _, err := issuer.Sweep(ctx, "tenant-a"); err != nil {
		t.Fatalf("Sweep: %v", err)
	}
	// Only the live nonce of tenant-a and tenant-b's record remain.
	if n := store.len(); n != 2 {
		t.Fatalf("%d records remain, want 2", n)
	}
	if _, err := issuer.Use(ctx, "tenant-a", caller, used.Value); !errors.Is(err, ErrUnknownNonce) {
		t.Fatalf("Use of a reclaimed nonce: err = %v, want ErrUnknownNonce", err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", caller, live.Value); err != nil {
		t.Fatalf("Use of the live nonce: %v", err)
	}
	if _, err := issuer.Sweep(ctx, "../x"); !errors.Is(err, ErrInvalidTenant) {
		t.Fatalf("Sweep with a bad tenant: err = %v, want ErrInvalidTenant", err)
	}
}

func TestNonce_IssueKeepsTheStoreBounded(t *testing.T) {
	ctx := context.Background()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	const lifetime = 30 * time.Second
	store := newMemStore()
	issuer := newIssuer(t, store, WithLifetime(lifetime), WithClock(clk.Now))

	// Ten nonces live at a time and none is ever presented. Without
	// cleanup, 1000 records would remain.
	for range 1000 {
		if _, err := issuer.Issue(ctx, "tenant-a", Binding{Caller: "node-1"}); err != nil {
			t.Fatalf("Issue: %v", err)
		}
		clk.Advance(lifetime / 10)
	}
	if n := store.len(); n > 40 {
		t.Fatalf("%d records remain after 1000 issues with 10 live, want at most 40", n)
	}
}

func TestNonce_SweepStoreFaults(t *testing.T) {
	ctx := context.Background()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	store := &faultyStore{memStore: newMemStore()}
	issuer := newIssuer(t, store, WithClock(clk.Now))
	caller := Binding{Caller: "node-1"}
	if _, err := issuer.Issue(ctx, "tenant-a", caller); err != nil {
		t.Fatalf("Issue: %v", err)
	}
	// A record that does not decode is not judged expired.
	if _, err := store.PutIfAbsent(ctx, nonceKey("tenant-a", bytes.Repeat([]byte{1}, NonceSize)), []byte("not json")); err != nil {
		t.Fatalf("seed: %v", err)
	}
	clk.Advance(DefaultLifetime)

	for name, set := range map[string]func(){
		"list":   func() { store.listErr = errStore },
		"read":   func() { store.getErr = errStore },
		"remove": func() { store.delErr = errStore },
	} {
		set()
		if _, err := issuer.Sweep(ctx, "tenant-a"); !errors.Is(err, errStore) {
			t.Fatalf("Sweep when %s fails: err = %v, want the store's error", name, err)
		}
		store.listErr, store.getErr, store.delErr = nil, nil, nil
	}

	// Cleanup failing does not fail issuance.
	store.listErr = errStore
	if _, err := issuer.Issue(ctx, "tenant-a", caller); err != nil {
		t.Fatalf("Issue while cleanup fails: %v", err)
	}
	store.listErr = nil
	if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != 1 {
		t.Fatalf("Sweep = (%d, %v), want (1, nil)", removed, err)
	}
	if n := store.len(); n != 2 {
		t.Fatalf("%d records remain, want the live one and the undecodable one", n)
	}
}

// A record that changed between the sweep's read and its delete stays, and
// the sweep does not count it.
func TestNonce_SweepLosesRace(t *testing.T) {
	ctx := context.Background()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	store := &faultyStore{memStore: newMemStore()}
	issuer := newIssuer(t, store, WithClock(clk.Now))
	nonce, err := issuer.Issue(ctx, "tenant-a", Binding{Caller: "node-1"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	clk.Advance(DefaultLifetime)

	changed := []byte(`{"changed":true}`)
	raced := 0
	store.beforeDelete = func(key string) {
		raced++
		data, _, err := store.Get(ctx, key)
		if err != nil {
			t.Errorf("Get: %v", err)
		}
		if swapped, err := store.CompareAndSwap(ctx, key, data, changed); err != nil || !swapped {
			t.Errorf("CompareAndSwap = (%v, %v), want (true, nil)", swapped, err)
		}
	}
	if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != 0 {
		t.Fatalf("Sweep that lost the race = (%d, %v), want (0, nil)", removed, err)
	}
	if raced != 1 {
		t.Fatalf("the sweep tried %d deletes, want 1", raced)
	}
	data, found, err := store.Get(ctx, nonceKey("tenant-a", nonce.Value))
	if err != nil || !found || !bytes.Equal(data, changed) {
		t.Fatalf("record after the sweep = (%s, %v, %v), want the changed one", data, found, err)
	}
}

// A use whose context is cancelled, before the read or before the swap, does
// not spend the nonce.
func TestNonce_ContextCancelled(t *testing.T) {
	caller := Binding{Caller: "node-1"}
	for name, inSwap := range map[string]bool{"before the read": false, "before the swap": true} {
		t.Run(name, func(t *testing.T) {
			store := &faultyStore{memStore: newMemStore(), honorContext: true}
			issuer := newIssuer(t, store)
			nonce, err := issuer.Issue(context.Background(), "tenant-a", caller)
			if err != nil {
				t.Fatalf("Issue: %v", err)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if inSwap {
				store.duringCAS = cancel
			} else {
				cancel()
			}
			if got, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, context.Canceled) || got != nil {
				t.Fatalf("Use with a cancelled context = (%v, %v), want context.Canceled", got, err)
			}
			store.duringCAS = nil
			if _, err := issuer.Use(context.Background(), "tenant-a", caller, nonce.Value); err != nil {
				t.Fatalf("Use after the cancelled one: %v", err)
			}
		})
	}
}

// A listing that fails while Issue reclaims expired records does not cost the
// caller its nonce: it is returned, stored and usable.
func TestNonce_IssueWithFailingList(t *testing.T) {
	ctx := context.Background()
	store := &faultyStore{memStore: newMemStore(), listErr: errStore}
	issuer := newIssuer(t, store)
	caller := Binding{Caller: "node-1"}
	nonce, err := issuer.Issue(ctx, "tenant-a", caller)
	if err != nil || nonce == nil {
		t.Fatalf("Issue while the list fails = (%v, %v), want a nonce", nonce, err)
	}
	if _, found, err := store.Get(ctx, nonceKey("tenant-a", nonce.Value)); err != nil || !found {
		t.Fatalf("stored record: found = %v, err = %v", found, err)
	}
	if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); err != nil {
		t.Fatalf("Use of the nonce: %v", err)
	}
}

// slowStoreIssuer returns an Issuer on a settable clock over a store whose
// faults the test sets.
func slowStoreIssuer(t *testing.T, lifetime time.Duration) (*Issuer, *faultyStore, *clock) {
	t.Helper()
	clk := &clock{now: time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)}
	store := &faultyStore{memStore: newMemStore()}
	return newIssuer(t, store, WithLifetime(lifetime), WithClock(clk.Now)), store, clk
}

func mustIssue(t *testing.T, issuer *Issuer) *Nonce {
	t.Helper()
	nonce, err := issuer.Issue(context.Background(), "tenant-a", Binding{Caller: "node-1"})
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}
	return nonce
}

// However long the store takes, a nonce that Issue returns is stored, has at
// least nine tenths of its lifetime left and never more than the whole.
func TestIssue_NeverSweepsTheNonceItReturns(t *testing.T) {
	ctx := context.Background()
	const lifetime = 40 * time.Second
	for name, slow := range map[string]func(*Issuer, *faultyStore, *clock){
		"the write outlasts the lifetime": func(_ *Issuer, store *faultyStore, clk *clock) {
			store.afterPut = func() { clk.Advance(2 * lifetime) }
		},
		"another node sweeps during the write": func(issuer *Issuer, store *faultyStore, clk *clock) {
			store.afterPut = func() {
				store.afterPut = nil
				clk.Advance(2 * lifetime)
				if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed == 0 {
					t.Errorf("Sweep on the other node = (%d, %v), want the late record removed", removed, err)
				}
			}
		},
		"every write takes a second": func(_ *Issuer, store *faultyStore, clk *clock) {
			store.afterPut = func() { clk.Advance(time.Second) }
			store.duringCAS = func() { clk.Advance(time.Second) }
		},
		"the cleanup outlasts the lifetime": func(_ *Issuer, store *faultyStore, clk *clock) {
			store.duringGet = func() { clk.Advance(lifetime) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			issuer, store, clk := slowStoreIssuer(t, lifetime)
			for range 3 {
				mustIssue(t, issuer)
			}
			slow(issuer, store, clk)
			nonce := mustIssue(t, issuer)
			store.duringGet, store.afterPut, store.duringCAS = nil, nil, nil

			left := nonce.ExpiresAt.Sub(clk.Now())
			if left < 36*time.Second || left > lifetime {
				t.Fatalf("%v is left of a returned nonce, want %v or at most a tenth less", left, lifetime)
			}
			clk.Advance(left - time.Nanosecond)
			if _, err := issuer.Use(ctx, "tenant-a", Binding{Caller: "node-1"}, nonce.Value); err != nil {
				t.Fatalf("Use at the end of the lifetime: %v", err)
			}
		})
	}

	// The times are written out: a tenth of the 40 s is 4 s.
	for _, tc := range []struct {
		name string
		// slow is what each write takes, but the fourth, which takes fourth.
		slow, fourth time.Duration
		writes       int
		refused      bool
	}{
		{"a store that never answers in time is refused", lifetime, lifetime, 4, true},
		{"a store just over a tenth each time is refused", 4*time.Second + time.Nanosecond, 4*time.Second + time.Nanosecond, 4, true},
		{"a fourth write of a tenth after three slow ones", 4*time.Second + time.Nanosecond, 4 * time.Second, 4, false},
		{"a first write of a tenth", 4 * time.Second, 4 * time.Second, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, store, clk := slowStoreIssuer(t, lifetime)
			writes := 0
			store.afterPut = func() {
				if writes++; writes == 4 {
					clk.Advance(tc.fourth)
					return
				}
				clk.Advance(tc.slow)
			}
			store.duringCAS = store.afterPut
			nonce, err := issuer.Issue(ctx, "tenant-a", Binding{Caller: "node-1"})
			if refused := err != nil; refused != tc.refused || (nonce == nil) != tc.refused {
				t.Fatalf("Issue = (%v, %v), want refused = %t", nonce, err, tc.refused)
			}
			if writes != tc.writes {
				t.Fatalf("the store was written %d times, want %d", writes, tc.writes)
			}
		})
	}

	t.Run("the second write fails", func(t *testing.T) {
		issuer, store, clk := slowStoreIssuer(t, lifetime)
		store.afterPut = func() { clk.Advance(lifetime) }
		store.casErr = errStore
		if nonce, err := issuer.Issue(ctx, "tenant-a", Binding{Caller: "node-1"}); !errors.Is(err, errStore) || nonce != nil {
			t.Fatalf("Issue = (%v, %v), want the store's error", nonce, err)
		}
	})
}

// steppedClock is a clock as time.Now is one: its readings carry a monotonic
// part, and the wall clock may be set without that part noticing.
type steppedClock struct {
	base time.Time
	// elapsed is the time that passed, and set how far the wall clock was set.
	elapsed, set time.Duration
}

// Now returns a reading whose wall clock and monotonic part differ. The time
// package makes no such value on request, so the monotonic part, the field ext
// of a Time that carries one, is put in place here; the test checks the result.
func (c *steppedClock) Now() time.Time {
	now, elapsed := c.base.Add(c.elapsed+c.set), c.base.Add(c.elapsed)
	ext, ok := reflect.TypeFor[time.Time]().FieldByName("ext")
	if !ok || ext.Type.Kind() != reflect.Int64 {
		panic("time.Time has no field ext of type int64")
	}
	*(*int64)(unsafe.Add(unsafe.Pointer(&now), ext.Offset)) = *(*int64)(unsafe.Add(unsafe.Pointer(&elapsed), ext.Offset))
	return now
}

// A wall clock that is set during the write hides neither how long the write
// took nor how much of the stored lifetime is gone.
func TestIssue_WallClockSetDuringTheWrite(t *testing.T) {
	const lifetime = 40 * time.Second
	for _, tc := range []struct {
		name string
		// took is how long the first write takes, and set how far the wall
		// clock is set during it.
		took, set time.Duration
		writes    int
	}{
		{"not set, a fast write", time.Second, 0, 1},
		{"set back during a slow write", 10 * time.Second, -9 * time.Second, 2},
		{"set back before the start of a fast write", time.Second, -2 * time.Second, 2},
		{"set forward during a fast write", time.Second, 9 * time.Second, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := &steppedClock{base: time.Now()}
			store := &faultyStore{memStore: newMemStore()}
			issuer := newIssuer(t, store, WithLifetime(lifetime), WithClock(clk.Now))
			writes := 1
			store.afterPut = func() {
				before := clk.Now()
				clk.elapsed += tc.took
				clk.set += tc.set
				after := clk.Now()
				if took, wall := after.Sub(before), after.Round(0).Sub(before.Round(0)); took != tc.took || wall != tc.took+tc.set {
					t.Fatalf("the test clock moved by %v and its wall clock by %v, want %v and %v", took, wall, tc.took, tc.took+tc.set)
				}
			}
			store.duringCAS = func() { writes++ }
			nonce := mustIssue(t, issuer)
			if writes != tc.writes {
				t.Fatalf("the store was written %d times, want %d", writes, tc.writes)
			}
			left := nonce.ExpiresAt.Sub(clk.Now().Round(0))
			if left < 36*time.Second || left > lifetime {
				t.Fatalf("%v is left of a returned nonce, want %v or at most a tenth less", left, lifetime)
			}
		})
	}
}

// A configured clock without a monotonic reading, set back during the write,
// does not hide how long the write took. The time in the bubble is the test's
// own, so nothing here waits or depends on the speed of the machine.
func TestIssue_WallOnlyClockSetBackDuringTheWrite(t *testing.T) {
	const lifetime = 40 * time.Second
	for _, tc := range []struct {
		name string
		// slow is how many writes take slowFor, by which the clock is then set
		// back; those after them take no time.
		slow    int
		slowFor time.Duration
		writes  int
		refused bool
	}{
		{"every write takes just over a tenth", storeAttempts, 4*time.Second + time.Nanosecond, 4, true},
		{"the first write takes just over a tenth", 1, 4*time.Second + time.Nanosecond, 2, false},
		{"the first write takes a tenth", 1, 4 * time.Second, 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				var set time.Duration
				wall := func() time.Time { return time.Now().UTC().Add(set) }
				store := &faultyStore{memStore: newMemStore()}
				issuer := newIssuer(t, store, WithLifetime(lifetime), WithClock(wall))
				writes := 0
				store.afterPut = func() {
					if writes++; writes <= tc.slow {
						before := wall()
						time.Sleep(tc.slowFor)
						set -= tc.slowFor
						if moved := wall().Sub(before); moved != 0 {
							t.Errorf("the configured clock moved by %v, want it to hide the write", moved)
						}
					}
				}
				store.duringCAS = store.afterPut
				nonce, err := issuer.Issue(t.Context(), "tenant-a", Binding{Caller: "node-1"})
				if refused := err != nil; refused != tc.refused || (nonce == nil) != tc.refused {
					t.Fatalf("Issue = (%v, %v), want refused = %t", nonce, err, tc.refused)
				}
				if writes != tc.writes {
					t.Fatalf("the store was written %d times, want %d", writes, tc.writes)
				}
			})
		})
	}
}

// A nonce lapses exactly one configured lifetime after the start of the write
// that made it usable, whatever that write and those before it took.
func TestUse_ExpiresOneLifetimeAfterTheActivation(t *testing.T) {
	ctx := context.Background()
	const lifetime = 40 * time.Second
	caller := Binding{Caller: "node-1"}
	for _, tc := range []struct {
		name string
		// first and second are how long the two writes take, and activated
		// is when the one that counts starts, from the call of Issue on.
		first, second, activated time.Duration
	}{
		{"a first write that takes no time", 0, 0, 0},
		{"a fast first write", time.Second, time.Second, 0},
		{"a first write of a tenth", 4 * time.Second, 0, 0},
		{"a first write of just over a tenth", 4*time.Second + time.Nanosecond, 0, 4*time.Second + time.Nanosecond},
		{"a retry that takes no time", 5 * time.Second, 0, 5 * time.Second},
		{"a fast retry", 5 * time.Second, time.Second, 5 * time.Second},
		{"a clock set back during the first write", -time.Second, time.Second, -time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, store, clk := slowStoreIssuer(t, lifetime)
			expires := clk.Now().Add(tc.activated + lifetime)
			store.afterPut = func() { clk.Advance(tc.first) }
			store.duringCAS = func() { clk.Advance(tc.second) }
			nonce := mustIssue(t, issuer)
			store.afterPut, store.duringCAS = nil, nil
			if !nonce.ExpiresAt.Equal(expires) {
				t.Errorf("ExpiresAt = %v, want %v", nonce.ExpiresAt, expires)
			}

			// The use is refused at the deadline and leaves the nonce unspent;
			// a node a nanosecond behind still accepts it.
			clk.Advance(expires.Sub(clk.Now()))
			if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceExpired) {
				t.Errorf("Use one lifetime after the activation: err = %v, want ErrNonceExpired", err)
			}
			clk.Advance(-time.Nanosecond)
			if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); err != nil {
				t.Errorf("Use just before that: %v", err)
			}
		})
	}
}

// A use that loses its write says why: ErrNonceUsed only when another use was
// first, ErrNonceExpired when the record expired and was removed meanwhile.
func TestUse_ExpiredAndSweptIsExpired(t *testing.T) {
	ctx := context.Background()
	const lifetime = 30 * time.Second
	caller := Binding{Caller: "node-1"}
	sweep := func(t *testing.T, issuer *Issuer, clk *clock) {
		t.Helper()
		clk.Advance(lifetime)
		if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != 1 {
			t.Errorf("Sweep = (%d, %v), want (1, nil)", removed, err)
		}
	}
	use := func(t *testing.T, issuer *Issuer, nonce *Nonce) {
		t.Helper()
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); err != nil {
			t.Errorf("the other Use: %v", err)
		}
	}
	for _, tc := range []struct {
		name string
		// meanwhile runs between the read and the write of the use.
		meanwhile func(*testing.T, *Issuer, *faultyStore, *clock, *Nonce)
		want      error
	}{
		{"expired and swept", func(t *testing.T, issuer *Issuer, _ *faultyStore, clk *clock, _ *Nonce) {
			sweep(t, issuer, clk)
		}, ErrNonceExpired},
		{"used, expired and swept", func(t *testing.T, issuer *Issuer, _ *faultyStore, clk *clock, nonce *Nonce) {
			use(t, issuer, nonce)
			sweep(t, issuer, clk)
		}, ErrNonceExpired},
		{"used and expired", func(t *testing.T, issuer *Issuer, _ *faultyStore, clk *clock, nonce *Nonce) {
			use(t, issuer, nonce)
			clk.Advance(lifetime)
		}, ErrNonceExpired},
		{"used", func(t *testing.T, issuer *Issuer, _ *faultyStore, _ *clock, nonce *Nonce) {
			use(t, issuer, nonce)
		}, ErrNonceUsed},
		{"the store fails", func(_ *testing.T, _ *Issuer, store *faultyStore, _ *clock, _ *Nonce) {
			store.casRefused, store.getErr = true, errStore
		}, errStore},
	} {
		t.Run(tc.name, func(t *testing.T) {
			issuer, store, clk := slowStoreIssuer(t, lifetime)
			nonce := mustIssue(t, issuer)
			store.duringCAS = func() {
				store.duringCAS = nil
				tc.meanwhile(t, issuer, store, clk, nonce)
			}
			if got, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("Use = (%v, %v), want %v", got, err, tc.want)
			}
		})
	}

	// A write refused for no reason is no use of the nonce, and neither is a
	// record that no longer decodes.
	for name, broken := range map[string][]byte{"unchanged": nil, "undecodable": []byte("not json")} {
		t.Run(name, func(t *testing.T) {
			issuer, store, _ := slowStoreIssuer(t, lifetime)
			nonce := mustIssue(t, issuer)
			store.casRefused = true
			store.duringCAS = func() {
				if broken != nil {
					store.mu.Lock()
					defer store.mu.Unlock()
					store.data[nonceKey("tenant-a", nonce.Value)] = broken
				}
			}
			got, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value)
			if err == nil || got != nil || errors.Is(err, ErrNonceUsed) || errors.Is(err, ErrNonceExpired) || errors.Is(err, ErrUnknownNonce) {
				t.Fatalf("Use = (%v, %v), want an error that says nothing of the nonce", got, err)
			}
		})
	}
}

// A use whose write is applied late was refused, and it spends the nonce: no
// second use succeeds, on any node.
func TestUse_LateCommitSpendsTheNonce(t *testing.T) {
	ctx := context.Background()
	const lifetime = 30 * time.Second
	caller := Binding{Caller: "node-1"}

	t.Run("applied after the expiry", func(t *testing.T) {
		issuer, store, clk := slowStoreIssuer(t, lifetime)
		nonce := mustIssue(t, issuer)
		behind := newIssuer(t, store, WithLifetime(lifetime), WithClock(func() time.Time { return nonce.IssuedAt }))
		store.duringCAS = func() { clk.Advance(lifetime) }
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceExpired) {
			t.Fatalf("Use whose write came late: err = %v, want ErrNonceExpired", err)
		}
		store.duringCAS = nil
		// No use of it was granted, so it is expired and not used.
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceExpired) {
			t.Fatalf("second Use: err = %v, want ErrNonceExpired", err)
		}
		// A node whose clock is behind still finds it spent.
		if _, err := behind.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceUsed) {
			t.Fatalf("second Use on a node whose clock is behind: err = %v, want ErrNonceUsed", err)
		}
	})

	t.Run("applied and reported as failed", func(t *testing.T) {
		issuer, store, _ := slowStoreIssuer(t, lifetime)
		nonce := mustIssue(t, issuer)
		store.afterCASErr = errStore
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, errStore) {
			t.Fatalf("Use whose answer was lost: err = %v, want the store's error", err)
		}
		store.afterCASErr = nil
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceUsed) {
			t.Fatalf("second Use: err = %v, want ErrNonceUsed", err)
		}
	})

	t.Run("applied during the second use", func(t *testing.T) {
		issuer, store, _ := slowStoreIssuer(t, lifetime)
		nonce := mustIssue(t, issuer)
		key := nonceKey("tenant-a", nonce.Value)
		unused, _, err := store.Get(ctx, key)
		if err != nil {
			t.Fatalf("Get: %v", err)
		}
		used, err := json.Marshal(record{Binding: caller, IssuedAt: nonce.IssuedAt, ExpiresAt: nonce.ExpiresAt, Used: true})
		if err != nil {
			t.Fatalf("Marshal: %v", err)
		}
		store.casErr = errStore
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, errStore) {
			t.Fatalf("Use whose write is under way: err = %v, want the store's error", err)
		}
		store.casErr = nil
		store.duringCAS = func() {
			if swapped, err := store.memStore.CompareAndSwap(ctx, key, unused, used); err != nil || !swapped {
				t.Errorf("the late write = (%v, %v), want (true, nil)", swapped, err)
			}
		}
		if _, err := issuer.Use(ctx, "tenant-a", caller, nonce.Value); !errors.Is(err, ErrNonceUsed) {
			t.Fatalf("second Use: err = %v, want ErrNonceUsed", err)
		}
	})
}

// A record that a use marks between the sweep's read and its delete is still
// an expired one, and the sweep removes it.
func TestSweep_RemovesARecordUsedMeanwhile(t *testing.T) {
	ctx := context.Background()
	issuer, store, clk := slowStoreIssuer(t, DefaultLifetime)
	nonce := mustIssue(t, issuer)
	// The use comes from a node whose clock is behind.
	behind := newIssuer(t, store, WithClock(func() time.Time { return nonce.IssuedAt }))
	clk.Advance(DefaultLifetime)

	store.beforeDelete = func(string) {
		store.beforeDelete = nil
		if _, err := behind.Use(ctx, "tenant-a", Binding{Caller: "node-1"}, nonce.Value); err != nil {
			t.Errorf("Use during the sweep: %v", err)
		}
	}
	if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != 1 {
		t.Fatalf("Sweep = (%d, %v), want (1, nil)", removed, err)
	}
	if n := store.len(); n != 0 {
		t.Fatalf("%d records remain, want none", n)
	}

	// A store that refuses the delete of an unchanged record leaves it
	// behind, so Sweep does not report success.
	mustIssue(t, issuer)
	clk.Advance(DefaultLifetime)
	store.delRefused = true
	if removed, err := issuer.Sweep(ctx, "tenant-a"); err == nil || removed != 0 {
		t.Fatalf("Sweep whose delete is refused = (%d, %v), want an error", removed, err)
	}
}

// Sweep goes on until no expired record is left, also of those that came
// while it was at work, and stops when its context is cancelled.
func TestSweep_RemovesMoreThanOnePass(t *testing.T) {
	const lifetime = 30 * time.Second
	for name, takenByOther := range map[string]bool{"removed here": false, "removed by another node": true} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			issuer, store, clk := slowStoreIssuer(t, lifetime)
			first := mustIssue(t, issuer)
			expired, _, err := store.Get(ctx, nonceKey("tenant-a", first.Value))
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			clk.Advance(lifetime)

			// Each of the first three deletes meets one more expired record,
			// which the listing of its pass does not hold.
			added := 0
			store.beforeDelete = func(key string) {
				if added == 3 {
					return
				}
				added++
				late := bytes.Repeat([]byte{byte(added)}, NonceSize)
				if _, err := store.PutIfAbsent(ctx, nonceKey("tenant-a", late), expired); err != nil {
					t.Errorf("seed: %v", err)
				}
				if takenByOther {
					if _, err := store.memStore.CompareAndDelete(ctx, key, expired); err != nil {
						t.Errorf("delete on the other node: %v", err)
					}
				}
			}
			want := 4
			if takenByOther {
				want = 1
			}
			if removed, err := issuer.Sweep(ctx, "tenant-a"); err != nil || removed != want {
				t.Fatalf("Sweep = (%d, %v), want (%d, nil)", removed, err, want)
			}
			if n := store.len(); n != 0 {
				t.Fatalf("%d records remain, want none", n)
			}
		})
	}

	t.Run("cancelled", func(t *testing.T) {
		issuer, store, clk := slowStoreIssuer(t, lifetime)
		for range 3 {
			mustIssue(t, issuer)
		}
		clk.Advance(lifetime)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		store.beforeDelete = func(string) { cancel() }
		if removed, err := issuer.Sweep(ctx, "tenant-a"); !errors.Is(err, context.Canceled) || removed != 1 {
			t.Fatalf("Sweep cancelled in its first delete = (%d, %v), want (1, context.Canceled)", removed, err)
		}
		if removed, err := issuer.Sweep(ctx, "tenant-a"); !errors.Is(err, context.Canceled) || removed != 0 {
			t.Fatalf("Sweep with a cancelled context = (%d, %v), want (0, context.Canceled)", removed, err)
		}
		if n := store.len(); n != 2 {
			t.Fatalf("%d records remain, want 2", n)
		}
	})

	t.Run("cancelled while the store fails", func(t *testing.T) {
		issuer, store, clk := slowStoreIssuer(t, lifetime)
		for range 3 {
			mustIssue(t, issuer)
		}
		clk.Advance(lifetime)
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		reads := 0
		store.duringGet = func() {
			if reads++; reads == 2 {
				cancel()
				store.getErr = errStore
			}
		}
		removed, err := issuer.Sweep(ctx, "tenant-a")
		if !errors.Is(err, context.Canceled) || !errors.Is(err, errStore) || removed != 1 {
			t.Fatalf("Sweep cancelled in a read that fails = (%d, %v), want 1 and both causes", removed, err)
		}
	})
}
