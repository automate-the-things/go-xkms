// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package storage

import (
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

func newGuardedBatcher(t *testing.T) (Backend, GuardedBatcher) {
	t.Helper()
	b := NewMemory()
	gb, ok := b.(GuardedBatcher)
	if !ok {
		t.Fatal("memory engine backend does not implement GuardedBatcher")
	}
	return b, gb
}

func TestEngineBackend_PutAllIfAllUnchanged_AppliesWhenGuardsHold(t *testing.T) {
	b, gb := newGuardedBatcher(t)
	ctx := t.Context()
	if err := b.Put(ctx, "meta", []byte("v1")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	if err := b.Put(ctx, "old", []byte("x")); err != nil {
		t.Fatalf("Put: %v", err)
	}

	ok, err := gb.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "meta", Value: []byte("v1")}, {Key: "value"}},
		[]qrdbsdk.KVWrite{{Key: "meta", Value: []byte("v2")}, {Key: "value", Value: []byte("secret")}, {Key: "old", Delete: true}},
	)
	if err != nil || !ok {
		t.Fatalf("PutAllIfAllUnchanged = %v, %v; want true, nil", ok, err)
	}
	for key, want := range map[string]string{"meta": "v2", "value": "secret"} {
		got, err := b.Get(ctx, key)
		if err != nil || string(got) != want {
			t.Errorf("Get(%s) = %q, %v; want %q", key, got, err, want)
		}
	}
	if _, err := b.Get(ctx, "old"); !errors.Is(err, ErrNotFound) {
		t.Errorf("Get(old) after delete: %v, want ErrNotFound", err)
	}
}

func TestEngineBackend_PutAllIfAllUnchanged_RefusesWhenAGuardFails(t *testing.T) {
	tests := []struct {
		name  string
		guard qrdbsdk.KVGuard
	}{
		{"absent guard on present key", qrdbsdk.KVGuard{Key: "meta"}},
		{"value guard on changed key", qrdbsdk.KVGuard{Key: "meta", Value: []byte("stale")}},
		{"value guard on absent key", qrdbsdk.KVGuard{Key: "missing", Value: []byte{}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, gb := newGuardedBatcher(t)
			ctx := t.Context()
			if err := b.Put(ctx, "meta", []byte("v1")); err != nil {
				t.Fatalf("Put: %v", err)
			}
			ok, err := gb.PutAllIfAllUnchanged(ctx,
				[]qrdbsdk.KVGuard{tt.guard},
				[]qrdbsdk.KVWrite{{Key: "value", Value: []byte("secret")}},
			)
			if err != nil || ok {
				t.Fatalf("PutAllIfAllUnchanged = %v, %v; want false, nil", ok, err)
			}
			if _, err := b.Get(ctx, "value"); !errors.Is(err, ErrNotFound) {
				t.Errorf("Get(value) after refused batch: %v, want ErrNotFound", err)
			}
		})
	}
}
