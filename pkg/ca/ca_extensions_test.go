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

package ca

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/require"
)

// lostSwapStore reports a lost compare-and-swap without writing while lose is set.
type lostSwapStore struct {
	storage.Backend
	lose atomic.Bool
}

func (s *lostSwapStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, []byte, error) {
	if s.lose.Load() {
		return false, nil, nil
	}
	return s.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, key, expected, next)
}

func TestRecordRevocation_LiveClaimIsPendingNotSuccess(t *testing.T) {
	ctx := context.Background()
	store := storage.NewMemory()
	fl := &flakyTlog{}
	c1 := newTlogHookCAStore(t, fl, store)
	c2 := newTlogHookCAStore(t, fl, store)
	serial := pendingRevocation(t, c1, fl, "live-claim.example.com")

	g := newGatedTlog()
	c1.transparencyLog = g
	c2.transparencyLog = g

	done := make(chan error, 1)
	go func() {
		_, err := c1.completeRevocationLog(ctx, serial)
		done <- err
	}()
	<-g.entered
	err := c2.Revoke(ctx, serial, 1)
	require.ErrorIs(t, err, ErrRevocationLogPending, "a live claim held elsewhere is not a completed append")
	close(g.release)
	require.NoError(t, <-done)

	require.Equal(t, []string{tlog.LogRevocation}, g.logs())
	require.ErrorIs(t, c2.Revoke(ctx, serial, 1), ErrAlreadyRevoked)
}

func TestRecordRevocation_LostClaimSwapIsPendingNotSuccess(t *testing.T) {
	ctx := context.Background()
	store := &lostSwapStore{Backend: storage.NewMemory()}
	fl := &flakyTlog{}
	c := newTlogHookCAStore(t, fl, store)
	serial := pendingRevocation(t, c, fl, "lost-swap.example.com")
	fl.rec.logs, fl.rec.entries = nil, nil

	store.lose.Store(true)
	require.ErrorIs(t, c.Revoke(ctx, serial, 1), ErrRevocationLogPending, "a lost claim swap with the record still pending is not success")
	require.Empty(t, fl.rec.logs)

	store.lose.Store(false)
	require.NoError(t, c.Revoke(ctx, serial, 1))
	require.Equal(t, []string{tlog.LogRevocation}, fl.rec.logs)
}
