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
	"context"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// PutAllIfAllUnchanged implements GuardedBatcher by prefixing every guard and
// write key and delegating to the inner backend, which supplies the atomicity.
// An inner backend without GuardedBatcher is refused with
// GuardedBatchUnsupportedError, which go-qrdb reads as "this store cannot".
func (p *PrefixBackend) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	gb, ok := p.inner.(GuardedBatcher)
	if !ok {
		return false, &GuardedBatchUnsupportedError{Err: ErrGuardedBatchUnsupported}
	}
	pg := make([]qrdbsdk.KVGuard, len(guards))
	for i, g := range guards {
		pg[i] = qrdbsdk.KVGuard{Key: p.prefix + g.Key, Value: g.Value}
	}
	pw := make([]qrdbsdk.KVWrite, len(writes))
	for i, w := range writes {
		pw[i] = qrdbsdk.KVWrite{Key: p.prefix + w.Key, Value: w.Value, Delete: w.Delete}
	}
	return gb.PutAllIfAllUnchanged(ctx, pg, pw)
}
