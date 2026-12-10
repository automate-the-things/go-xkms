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

package storage_test

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/storagetest"
)

func TestEngineBackend_GuardedBatchContract(t *testing.T) {
	storagetest.RunGuardedBatchContract(t, storagetest.Config{
		NewBackend: func(t *testing.T) storage.Backend {
			b := storage.NewMemory()
			t.Cleanup(func() { _ = b.Close() })
			return b
		},
	})
}

func TestNewFile_GuardedBatchContract(t *testing.T) {
	storagetest.RunGuardedBatchContract(t, storagetest.Config{
		NewBackend: func(t *testing.T) storage.Backend {
			b, err := storage.NewFile(t.TempDir())
			if err != nil {
				t.Fatalf("NewFile: %v", err)
			}
			t.Cleanup(func() { _ = b.Close() })
			return b
		},
	})
}

func TestNewPebble_GuardedBatchContract(t *testing.T) {
	storagetest.RunGuardedBatchContract(t, storagetest.Config{
		NewBackend: func(t *testing.T) storage.Backend {
			b, err := storage.NewPebble(t.TempDir())
			if err != nil {
				t.Fatalf("NewPebble: %v", err)
			}
			t.Cleanup(func() { _ = b.Close() })
			return b
		},
	})
}

func TestPrefixBackend_GuardedBatchContract(t *testing.T) {
	storagetest.RunGuardedBatchContract(t, storagetest.Config{
		NewBackend: func(t *testing.T) storage.Backend {
			inner := storage.NewMemory()
			t.Cleanup(func() { _ = inner.Close() })
			p, err := storage.NewPrefixBackend(inner, "tenant-a/")
			if err != nil {
				t.Fatalf("NewPrefixBackend: %v", err)
			}
			return p
		},
	})
}

// The prefix must reach the inner backend: a guard and a write through the
// wrapper act on the namespaced keys, never on the bare ones.
func TestPrefixBackend_GuardedBatchNamespacesTheKeys(t *testing.T) {
	ctx := t.Context()
	inner := storage.NewMemory()
	t.Cleanup(func() { _ = inner.Close() })
	p, err := storage.NewPrefixBackend(inner, "tenant-a/")
	if err != nil {
		t.Fatalf("NewPrefixBackend: %v", err)
	}
	// The bare key exists; the namespaced one does not, so an absent guard
	// through the wrapper must hold.
	if err := inner.Put(ctx, "secret", []byte("A")); err != nil {
		t.Fatalf("inner Put: %v", err)
	}
	gb, ok := storage.Backend(p).(storage.GuardedBatcher)
	if !ok {
		t.Fatalf("%T does not implement storage.GuardedBatcher", p)
	}
	applied, err := gb.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "secret"}},
		[]qrdbsdk.KVWrite{{Key: "secret", Value: []byte("B")}})
	if err != nil || !applied {
		t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (true, nil)", applied, err)
	}
	if got, _ := inner.Get(ctx, "tenant-a/secret"); string(got) != "B" {
		t.Fatalf("namespaced key = %q, want B", got)
	}
	if got, _ := inner.Get(ctx, "secret"); string(got) != "A" {
		t.Fatalf("bare key = %q, want untouched A", got)
	}
}
