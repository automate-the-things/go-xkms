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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// ErrGuardedBatchUnsupported is the refusal of a wrapper whose inner backend
// does not implement GuardedBatcher; it is reported inside
// GuardedBatchUnsupportedError.
var ErrGuardedBatchUnsupported = errors.New("storage: guarded batch write not supported by backend")

// GuardedBatchUnsupportedError reports a guarded batch refused because the
// store behind it cannot run one atomically. go-xkms returns it from every
// MultiGuardedBatchKVStore it hands go-qrdb, so the SDK's capability probe
// reads the refusal as "this store cannot" and fails closed instead of
// running the batch as a loop of independent writes.
//
// It matches qrdbsdk.ErrKVAtomicWriteUnsupported under errors.Is (the SDK's
// one marker for the condition) and qrdbsdk.ErrKVNotApplied (a refused
// capability wrote nothing), and Unwraps to the backend's own refusal.
type GuardedBatchUnsupportedError struct {
	Err error
}

// Error describes the refused capability and the backend's cause.
func (e *GuardedBatchUnsupportedError) Error() string {
	msg := "storage: backend does not support guarded batches"
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Is reports the SDK's ErrKVAtomicWriteUnsupported and ErrKVNotApplied
// markers.
func (e *GuardedBatchUnsupportedError) Is(target error) bool {
	return target == qrdbsdk.ErrKVAtomicWriteUnsupported || target == qrdbsdk.ErrKVNotApplied
}

// Unwrap returns the backend's own refusal.
func (e *GuardedBatchUnsupportedError) Unwrap() error {
	return e.Err
}
