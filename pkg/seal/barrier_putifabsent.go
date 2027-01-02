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

package seal

import (
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// BarrierBackend adapts a go-qrdb *Barrier (StorageBarrier) to the
// storage.Backend interface. The embedded barrier natively implements every
// Backend method — including the PutIfAbsent compare-and-set, which the
// upstream StorageBarrier delegates to its base backend's consistency domain.
// Three optional methods are overridden here: CompareAndDelete and
// CompareAndSwap add logic of their own (see each method), and
// PutAllIfAllUnchanged only forwards to the barrier.
type BarrierBackend struct {
	*Barrier
}

// Compile-time assertion that BarrierBackend satisfies storage.Backend.
var _ storage.Backend = (*BarrierBackend)(nil)

// And the fenced create, promoted from go-qrdb's barrier, which encrypts and
// delegates the decision to its base.
var _ storage.FencedCreator = (*BarrierBackend)(nil)

// And the optional guarded-delete capability. barrier_compareanddelete.go
// overrides the embedded barrier's method so the absent-key clause holds.
// Asserted because storage.CompareAndDeleter's documentation names this type;
// it is run through the shared conformance suite like every other claimant.
var _ storage.CompareAndDeleter = (*BarrierBackend)(nil)

// NewBarrierBackend wraps a barrier so it satisfies storage.Backend. A nil
// barrier yields a nil backend so callers can pass the result straight through.
func NewBarrierBackend(b *Barrier) *BarrierBackend {
	if b == nil {
		return nil
	}
	return &BarrierBackend{Barrier: b}
}
