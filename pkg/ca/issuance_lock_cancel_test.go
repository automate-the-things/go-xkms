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

package ca

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// TestIssuanceLocks_WaitEndsWithContext: an operation waiting for a name
// another operation holds stops waiting when its context ends, and returns
// the context's error holding nothing.
func TestIssuanceLocks_WaitEndsWithContext(t *testing.T) {
	var locks issuanceLocks
	_, release, err := locks.lock(context.Background(), nameLockKey("busy.example.com"))
	require.NoError(t, err)
	defer release()

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, unlock, err := locks.lock(ctx, nameLockKey("busy.example.com"))
		if err == nil {
			unlock()
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("the wait for the lock did not end with its context")
	}
}

// TestIssuanceLocks_CanceledContextTakesNothing: a lock call with a context
// that has already ended returns its error, even when the lock is free, so
// a canceled operation never starts its protected work.
func TestIssuanceLocks_CanceledContextTakesNothing(t *testing.T) {
	var locks issuanceLocks
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, unlock, err := locks.lock(ctx, nameLockKey("free.example.com"))
	unlock()
	require.ErrorIs(t, err, context.Canceled)

	_, release, err := locks.lock(context.Background(), nameLockKey("free.example.com"))
	require.NoError(t, err, "the canceled call left the lock free")
	release()
}
