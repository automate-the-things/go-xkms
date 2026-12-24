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
	"errors"
	"testing"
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
