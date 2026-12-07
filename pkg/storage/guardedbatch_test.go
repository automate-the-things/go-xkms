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
	"bytes"
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

func TestEngineBackend_PutAllIfAllUnchanged(t *testing.T) {
	ctx := context.Background()
	b := NewMemory()
	t.Cleanup(func() { _ = b.Close() })

	gb, ok := b.(GuardedBatcher)
	if !ok {
		t.Fatal("the engine backend must offer guarded batches")
	}
	if err := b.Put(ctx, "meta", []byte("v1")); err != nil {
		t.Fatalf("Put(meta): %v", err)
	}
	if err := b.Put(ctx, "old", []byte("gone")); err != nil {
		t.Fatalf("Put(old): %v", err)
	}

	assertValue := func(key string, want []byte) {
		t.Helper()
		got, err := b.Get(ctx, key)
		if want == nil {
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("Get(%s) = (%q, %v), want ErrNotFound", key, got, err)
			}
			return
		}
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("Get(%s) = (%q, %v), want %q", key, got, err, want)
		}
	}

	writes := []qrdbsdk.KVWrite{
		{Key: "value", Value: []byte("secret")},
		{Key: "meta", Value: []byte("v2")},
		{Key: "old", Delete: true},
	}

	t.Run("expected value guard that does not hold writes nothing", func(t *testing.T) {
		ok, err := gb.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: "meta", Value: []byte("v0")}}, writes)
		if err != nil || ok {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (false, nil)", ok, err)
		}
		assertValue("value", nil)
		assertValue("meta", []byte("v1"))
		assertValue("old", []byte("gone"))
	})

	t.Run("absence guard on a present key writes nothing", func(t *testing.T) {
		ok, err := gb.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: "old"}}, writes)
		if err != nil || ok {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (false, nil)", ok, err)
		}
		assertValue("value", nil)
		assertValue("old", []byte("gone"))
	})

	t.Run("expected value guard on an absent key writes nothing", func(t *testing.T) {
		ok, err := gb.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: "value", Value: []byte{}}}, writes)
		if err != nil || ok {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (false, nil)", ok, err)
		}
		assertValue("value", nil)
	})

	t.Run("holding guards apply every write", func(t *testing.T) {
		guards := []qrdbsdk.KVGuard{
			{Key: "value"},
			{Key: "meta", Value: []byte("v1")},
		}
		ok, err := gb.PutAllIfAllUnchanged(ctx, guards, writes)
		if err != nil || !ok {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (true, nil)", ok, err)
		}
		assertValue("value", []byte("secret"))
		assertValue("meta", []byte("v2"))
		assertValue("old", nil)
	})
}
