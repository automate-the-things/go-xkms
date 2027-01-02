// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func rotationEvent(resource string, size int) *AuditEvent {
	return &AuditEvent{
		EventType: EventChallengeFailed,
		Actor:     "account:1",
		Resource:  resource,
		Action:    "validate",
		Result:    ResultSuccess,
		Details:   map[string]interface{}{"filler": strings.Repeat("x", size)},
	}
}

func newRotatingLogger(t *testing.T) (*FileAuditLogger, string) {
	t.Helper()
	config := &Config{
		Enabled:              true,
		LogPath:              filepath.Join(t.TempDir(), "audit.log"),
		MaxSizeMB:            1,
		BufferSize:           64,
		FlushIntervalSeconds: 60,
	}
	made, err := NewFileAuditLogger(config)
	require.NoError(t, err)
	logger, ok := made.(*FileAuditLogger)
	require.True(t, ok)
	t.Cleanup(func() { assert.NoError(t, logger.Close()) })
	return logger, config.LogPath
}

// A rotation between the write of a record and its Flush leaves the record in
// the rotated file, which is synced before the writer moves on.
func TestFlush_RotationAfterTheWriteSyncsTheOldFile(t *testing.T) {
	logger, path := newRotatingLogger(t)
	var synced []os.FileInfo
	logger.syncFile = func(f *os.File) error {
		info, err := f.Stat()
		synced = append(synced, info)
		return errors.Join(err, f.Sync())
	}
	require.NoError(t, logger.writeEvent(rotationEvent("the-record", 600*1024)))
	holds, err := os.Stat(path)
	require.NoError(t, err)

	require.NoError(t, logger.writeEvent(rotationEvent("the-next", 600*1024)))
	now, err := os.Stat(path)
	require.NoError(t, err)
	require.False(t, os.SameFile(holds, now), "the second record rotates the log")
	require.NoError(t, logger.Flush())

	require.Len(t, synced, 2)
	assert.True(t, os.SameFile(holds, synced[0]), "the file that holds the record is synced")
	assert.Equal(t, holds.Size(), synced[0].Size(), "with the record in it")
	assert.True(t, os.SameFile(now, synced[1]))
}

// The next Flush reports a rotated file that could not be synced.
func TestFlush_ReportsAFailedSyncBeforeRotation(t *testing.T) {
	logger, _ := newRotatingLogger(t)
	require.NoError(t, logger.writeEvent(rotationEvent("the-record", 600*1024)))
	diskFull := errors.New("disk full")
	logger.syncFile = func(*os.File) error { return diskFull }
	require.NoError(t, logger.writeEvent(rotationEvent("the-next", 600*1024)))
	logger.syncFile = nil

	assert.ErrorContains(t, logger.Flush(), diskFull.Error())
	assert.NoError(t, logger.Flush(), "it is reported once")
}

// A flush that meets a closed buffer ends, and writes no null record.
func TestFlush_EndsOnAClosedBuffer(t *testing.T) {
	logger, path := newRotatingLogger(t)
	require.NoError(t, logger.Log(context.Background(), rotationEvent("last", 1)))
	require.NoError(t, logger.Close())
	// The state of a Flush that passed its closed check before Close.
	logger.closed.Store(false)
	t.Cleanup(func() { logger.closed.Store(true) })

	requireEnds(t, logger, func() { assert.NoError(t, logger.Flush()) })
	assertNoNullRecord(t, path, 1)
}

func TestFlush_AgainstClose(t *testing.T) {
	for range 25 {
		logger, path := newRotatingLogger(t)
		const records = 20
		for range records {
			require.NoError(t, logger.Log(context.Background(), rotationEvent("r", 1)))
		}
		var ended sync.WaitGroup
		for range 4 {
			ended.Go(func() {
				if err := logger.Flush(); err != nil {
					assert.ErrorIs(t, err, ErrLoggerClosed)
				}
			})
		}
		ended.Go(func() { assert.NoError(t, logger.Close()) })
		requireEnds(t, logger, ended.Wait)
		assertNoNullRecord(t, path, records)
	}
}

// requireEnds fails the test when wait does not end. It then keeps the logger's
// lock, so a flush without end writes no more.
func requireEnds(t *testing.T, logger *FileAuditLogger, wait func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait()
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		logger.mu.Lock()
		t.Fatal("Flush does not end on a closed buffer")
	}
}

func assertNoNullRecord(t *testing.T, path string, records int) {
	t.Helper()
	written, err := os.ReadFile(path)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(string(written)), "\n")
	assert.NotContains(t, lines, "null")
	assert.Len(t, lines, records)
}
