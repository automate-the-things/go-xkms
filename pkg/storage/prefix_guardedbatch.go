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

import "context"

// PutAllIfAllUnchanged implements GuardedBatcher by prefixing every guard and
// write key and delegating to the inner backend, which supplies the atomicity.
func (p *PrefixBackend) PutAllIfAllUnchanged(ctx context.Context, guards []Guard, writes []KV) (bool, error) {
	gb, ok := p.inner.(GuardedBatcher)
	if !ok {
		return false, ErrGuardedBatchUnsupported
	}
	pg := make([]Guard, len(guards))
	for i, g := range guards {
		pg[i] = Guard{Key: p.prefix + g.Key, Value: g.Value}
	}
	pw := make([]KV, len(writes))
	for i, w := range writes {
		pw[i] = KV{Key: p.prefix + w.Key, Value: w.Value, Delete: w.Delete}
	}
	return gb.PutAllIfAllUnchanged(ctx, pg, pw)
}
