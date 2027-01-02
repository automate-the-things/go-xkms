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

package server

import (
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/dirlock"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// TestHeldTPM_ClosesInOneStep proves the held connection closes and stops
// being the held one under the lock reads and opens take, and that every read
// and open after it is refused, also when the close failed.
func TestHeldTPM_ClosesInOneStep(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	held := &tpm2backend.Backend{}
	s.heldTPM.hold(held)
	require.True(t, s.heldTPM.holds(held))

	failed := errors.New("close failed")
	require.ErrorIs(t, s.heldTPM.close(held, func() error {
		assert.False(t, s.heldTPM.mu.TryLock(), "a read could run during the close")
		return failed
	}), failed)
	assert.False(t, s.heldTPM.holds(held))

	_, err := s.presealReader().read(t.Context(), "platform/awskms-credential")
	require.ErrorIs(t, err, errHeldTPMClosed)
	_, err = s.heldTPM.open(func() (*tpm2backend.Backend, error) {
		t.Error("the TPM was opened again")
		return nil, nil
	})
	require.ErrorIs(t, err, errHeldTPMClosed)
}

// TestHeldTPM_ClosesAnotherProviderWithoutTheLock proves the close of a
// provider that is not the held one leaves the connection held and does not
// keep reads out: such a close can wait for a request that waits for a read.
func TestHeldTPM_ClosesAnotherProviderWithoutTheLock(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	held := &tpm2backend.Backend{}
	s.heldTPM.hold(held)
	for _, other := range []any{nil, "another provider", (*tpm2backend.Backend)(nil), &tpm2backend.Backend{}} {
		closed := false
		require.NoError(t, s.heldTPM.close(other, func() error {
			closed = true
			require.True(t, s.heldTPM.mu.TryLock())
			s.heldTPM.mu.Unlock()
			return nil
		}))
		require.True(t, closed)
		require.True(t, s.heldTPM.holds(held))
	}
}

// TestOpenPresealKeys_WaitsForAWriter proves a read opens the key directory
// under the lock its writers take: opening the directory removes temporary
// files, and without the lock that could be the one a writer is filling.
func TestOpenPresealKeys_WaitsForAWriter(t *testing.T) {
	dir := t.TempDir()
	writer, err := dirlock.Open(dir)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, writer.Close()) })
	require.NoError(t, writer.Lock(t.Context()))

	opened := make(chan error, 1)
	go func() {
		_, closeKeys, err := openPresealKeys(dir, slog.New(slog.DiscardHandler))
		if err == nil {
			err = closeKeys()
		}
		opened <- err
	}()
	select {
	case err := <-opened:
		t.Errorf("the key directory was opened while a writer held its lock (error: %v)", err)
		require.NoError(t, writer.Unlock())
		return
	case <-time.After(500 * time.Millisecond):
	}
	require.NoError(t, writer.Unlock())
	select {
	case err := <-opened:
		require.NoError(t, err)
	case <-time.After(time.Minute):
		t.Fatal("the key directory was not opened after the writer released its lock")
	}
}
