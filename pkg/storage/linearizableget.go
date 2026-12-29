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

package storage

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

var (
	_ LinearizableGetter = (*qrdb.Backend)(nil)
	_ LinearizableGetter = (*PrefixBackend)(nil)
)

// LinearizableGetter is an OPTIONAL capability of a Backend whose Get may
// miss a write another node has already committed, as a replica's local read
// does. A caller for which a stale miss is unsafe confirms the miss with it.
//
// A backend without it must be one whose Get already sees every committed
// write: a store in this process, or qrdb.KVStoreBackend. A decorator over a
// backend that may lag must forward it, else the lag is hidden.
type LinearizableGetter interface {
	// GetLinearizable is Get, but sees every write committed before the call.
	// Only ErrNotFound means that the key is absent. The read needs the
	// cluster's leader and may wait as long as ctx allows, so the caller must
	// bound ctx.
	GetLinearizable(ctx context.Context, key string) ([]byte, error)
}

// GetLinearizable prefixes the key and delegates to the wrapped backend's
// GetLinearizable, or to its Get when it has none (see LinearizableGetter).
func (p *PrefixBackend) GetLinearizable(ctx context.Context, key string) ([]byte, error) {
	if lg, ok := p.inner.(LinearizableGetter); ok {
		return lg.GetLinearizable(ctx, p.prefix+key)
	}
	return p.inner.Get(ctx, p.prefix+key)
}
