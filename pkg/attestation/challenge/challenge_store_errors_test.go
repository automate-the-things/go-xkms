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
	// duringCAS runs before the swap is applied, as a store that stalls
	// in the write.
	duringCAS func()
}

func (f *faultyStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if f.getErr != nil {
		return nil, false, f.getErr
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
	return f.memStore.CompareAndSwap(ctx, key, expected, next)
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
