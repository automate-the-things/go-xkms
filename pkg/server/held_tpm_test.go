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
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/dirlock"
)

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
