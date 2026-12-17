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

package storagetest

import (
	"bytes"
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// RunGuardedBatchContract pins storage.GuardedBatcher on a backend: the batch
// lands whole when every guard holds, nothing lands when one guard fails, and
// of N concurrent writers guarding the same key exactly one wins.
func RunGuardedBatchContract(t *testing.T, cfg Config) {
	t.Helper()
	ctx := context.Background()
	k := cfg.key()
	k2, k3 := k+"-second", k+"-third"
	a, b := cfg.valueA(), cfg.valueB()

	t.Run("AllGuardsHold_AllWritten", func(t *testing.T) {
		be := cfg.NewBackend(t)
		gb := requireGuardedBatcher(t, be)
		mustPut(t, be, k2, a)
		mustPut(t, be, k3, a)

		applied, err := gb.PutAllIfAllUnchanged(ctx,
			[]qrdbsdk.KVGuard{{Key: k, Value: nil}, {Key: k2, Value: a}},
			[]qrdbsdk.KVWrite{{Key: k, Value: b}, {Key: k2, Value: b}, {Key: k3, Delete: true}})
		if err != nil || !applied {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (true, nil)", applied, err)
		}
		wantValue(t, be, k, b)
		wantValue(t, be, k2, b)
		wantAbsent(t, be, k3)
	})

	t.Run("OneGuardFails_NothingWritten", func(t *testing.T) {
		be := cfg.NewBackend(t)
		gb := requireGuardedBatcher(t, be)
		mustPut(t, be, k2, a)
		mustPut(t, be, k3, a)

		// The first guard holds, the second does not (k2 holds a, not b).
		applied, err := gb.PutAllIfAllUnchanged(ctx,
			[]qrdbsdk.KVGuard{{Key: k, Value: nil}, {Key: k2, Value: b}},
			[]qrdbsdk.KVWrite{{Key: k, Value: b}, {Key: k2, Value: b}, {Key: k3, Delete: true}})
		if err != nil || applied {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (false, nil)", applied, err)
		}
		wantAbsent(t, be, k)
		wantValue(t, be, k2, a)
		wantValue(t, be, k3, a)
	})

	t.Run("AbsentGuardOnPresentKey_Refuses", func(t *testing.T) {
		be := cfg.NewBackend(t)
		gb := requireGuardedBatcher(t, be)
		mustPut(t, be, k, a)

		applied, err := gb.PutAllIfAllUnchanged(ctx,
			[]qrdbsdk.KVGuard{{Key: k, Value: nil}},
			[]qrdbsdk.KVWrite{{Key: k, Value: b}, {Key: k2, Value: b}})
		if err != nil || applied {
			t.Fatalf("PutAllIfAllUnchanged = (%v, %v), want (false, nil)", applied, err)
		}
		wantValue(t, be, k, a)
		wantAbsent(t, be, k2)
	})

	t.Run("ConcurrentWriters_ExactlyOneWins", func(t *testing.T) {
		racers := cfg.Racers
		if racers < 0 {
			t.Skip("backend test double is not safe for concurrent use")
		}
		if racers == 0 {
			racers = 16
		}
		be := cfg.NewBackend(t)
		gb := requireGuardedBatcher(t, be)
		mustPut(t, be, k, a)

		var wins atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		errs := make(chan error, racers)
		for i := 0; i < racers; i++ {
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				<-start
				applied, err := gb.PutAllIfAllUnchanged(ctx,
					[]qrdbsdk.KVGuard{{Key: k, Value: a}},
					[]qrdbsdk.KVWrite{{Key: k, Value: b}, {Key: fmt.Sprintf("%s-racer-%d", k, i), Value: a}})
				if err != nil {
					errs <- err
					return
				}
				if applied {
					wins.Add(1)
				}
			}(i)
		}
		close(start)
		wg.Wait()
		close(errs)
		for err := range errs {
			t.Errorf("racer error: %v", err)
		}
		if got := wins.Load(); got != 1 {
			t.Fatalf("winners = %d, want exactly 1", got)
		}
		wantValue(t, be, k, b)
	})
}

func requireGuardedBatcher(t *testing.T, b storage.Backend) storage.GuardedBatcher {
	t.Helper()
	gb, ok := b.(storage.GuardedBatcher)
	if !ok {
		t.Fatalf("storagetest: %T does not implement storage.GuardedBatcher", b)
	}
	return gb
}

func mustPut(t *testing.T, b storage.Backend, key string, value []byte) {
	t.Helper()
	if err := b.Put(context.Background(), key, value); err != nil {
		t.Fatalf("Put(%q): %v", key, err)
	}
}

func wantValue(t *testing.T, b storage.Backend, key string, want []byte) {
	t.Helper()
	got, err := b.Get(context.Background(), key)
	if err != nil {
		t.Fatalf("Get(%q): %v", key, err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Get(%q) = %q, want %q", key, got, want)
	}
}

func wantAbsent(t *testing.T, b storage.Backend, key string) {
	t.Helper()
	ok, err := b.Exists(context.Background(), key)
	if err != nil {
		t.Fatalf("Exists(%q): %v", key, err)
	}
	if ok {
		t.Fatalf("Exists(%q) = true, want absent", key)
	}
}
