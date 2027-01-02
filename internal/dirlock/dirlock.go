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

// Package dirlock is an exclusive advisory lock on a directory that holds
// against other processes and against other handles of the same process.
package dirlock

import (
	"context"
	"time"
)

// pollInterval is how long Lock waits between two attempts. The lock is meant
// for a handful of small reads and writes, so a short fixed poll keeps the
// wait low without a blocking lock call, which would not obey a context.
const pollInterval = time.Millisecond

// Lock waits until l holds the lock or ctx ends, and then returns the error of
// ctx. It tries once also when ctx has ended already.
//
// The lock belongs to the open handle and not to the process: two handles that
// one process opened exclude each other as those of two processes do. A caller
// that opens a handle for each use needs no mutex beside it, and one that opens
// a second handle while it holds the lock waits for itself.
func (l *Handle) Lock(ctx context.Context) error {
	for {
		acquired, err := l.tryLock()
		if err != nil || acquired {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(pollInterval):
		}
	}
}
