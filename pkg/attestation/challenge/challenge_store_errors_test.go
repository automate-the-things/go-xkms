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
	"testing"
	"time"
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
	// duringCAS runs before the swap is applied, as a store that stalls
	// in the write.
	duringCAS func()
	// beforeDelete runs before the delete is applied, as another node that
	// writes between the sweep's read and its delete.
	beforeDelete func(key string)
	// honorContext refuses a read or swap whose context is done, as a
	// networked store does.
	honorContext bool
}

func (f *faultyStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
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
	return f.memStore.PutIfAbsent(ctx, key, value)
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
	return f.memStore.CompareAndSwap(ctx, key, expected, next)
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
