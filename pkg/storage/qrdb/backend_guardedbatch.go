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

package qrdb

import (
	"context"

	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// Guard is one condition of a guarded batch (go-qrdb kvstore.Guard): a nil
// Value requires Key to be absent; a non-nil Value requires Key to be present
// and hold exactly Value. pkg/storage re-exports it as storage.Guard.
type Guard struct {
	Key   string
	Value []byte
}

// KV is one write of a guarded batch (go-qrdb kvstore.KV): a put of Value
// under Key, or a delete of Key when Delete is set. pkg/storage re-exports it
// as storage.KV.
type KV struct {
	Key    string
	Value  []byte
	Delete bool
}

// PutAllIfAllUnchanged implements storage.GuardedBatcher as ONE QRDB
// transaction: every guard becomes compares the state machine ANDs, every
// write a success op, so the batch commits whole or not at all, atomically
// across the cluster. A client without the transaction service refuses with
// ErrTransactionsUnsupported rather than approximating the batch.
//
// A nil guard value requires absence (version == 0). A non-nil guard value
// requires presence (version > 0) AND an equal value: a value-only compare
// would match an absent key for an empty expected, the hole
// backend_compareandswap.go closes the same way.
func (b *Backend) PutAllIfAllUnchanged(ctx context.Context, guards []Guard, writes []KV) (bool, error) {
	const op = "put-all-if-all-unchanged"
	ctx, err := b.callContext(ctx)
	if err != nil {
		return false, &BackendError{Op: op, Err: err}
	}
	txClient, ok := b.client.(transport.TransactionClient)
	if !ok {
		return false, &BackendError{Op: op, Err: ErrTransactionsUnsupported}
	}

	req := &transport.TransactionRequest{
		Compares:   make([]transport.Compare, 0, 2*len(guards)),
		SuccessOps: make([]transport.Op, 0, len(writes)),
	}
	for _, g := range guards {
		if g.Value == nil {
			req.Compares = append(req.Compares, transport.Compare{
				Key: []byte(g.Key), Target: transport.CompareVersion,
				Result: transport.CompareEqual, Version: 0,
			})
			continue
		}
		req.Compares = append(req.Compares,
			transport.Compare{
				Key: []byte(g.Key), Target: transport.CompareVersion,
				Result: transport.CompareGreater, Version: 0,
			},
			transport.Compare{
				Key: []byte(g.Key), Target: transport.CompareValue,
				Result: transport.CompareEqual, Value: g.Value,
			})
	}
	for _, w := range writes {
		if w.Delete {
			req.SuccessOps = append(req.SuccessOps, transport.Op{Type: transport.OpDelete, Key: []byte(w.Key)})
			continue
		}
		req.SuccessOps = append(req.SuccessOps, transport.Op{Type: transport.OpPut, Key: []byte(w.Key), Value: w.Value})
	}

	resp, err := txClient.ExecuteTransaction(ctx, req)
	if err != nil {
		return false, &BackendError{Op: op, Err: err}
	}
	return resp.Succeeded, nil
}
