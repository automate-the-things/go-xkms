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

package file

import (
	"context"
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// PutAllIfAllUnchanged implements storage.GuardedBatcher. Every key is
// validated first, then the inner backend's atomic batch runs under the
// cross-process lock, the same lock CompareAndSwap takes, so a second process
// sharing rootDir cannot interleave between the guards and the writes.
func (f *FileStorage) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	for _, g := range guards {
		if err := validateStorageKey(g.Key); err != nil {
			return false, &errs.Wrapped{Msg: fmt.Sprintf("file storage: invalid key %q", g.Key), Err: err}
		}
	}
	for _, w := range writes {
		if err := validateStorageKey(w.Key); err != nil {
			return false, &errs.Wrapped{Msg: fmt.Sprintf("file storage: invalid key %q", w.Key), Err: err}
		}
	}
	gb, ok := f.backend.(storage.GuardedBatcher)
	if !ok {
		return false, &storage.GuardedBatchUnsupportedError{Err: storage.ErrGuardedBatchUnsupported}
	}

	var applied bool
	err := withCrossProcessLock(ctx, f.rootDir, func() error {
		var batchErr error
		applied, batchErr = gb.PutAllIfAllUnchanged(ctx, guards, writes)
		return batchErr
	})
	return applied, err
}
