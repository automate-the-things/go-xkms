//go:build codec_json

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

package audit

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// failingOnceWriter fails its first write, says so on failed, and passes every
// later one on.
type failingOnceWriter struct {
	io.WriteCloser
	once   sync.Once
	failed chan struct{}
}

func (w *failingOnceWriter) Write(p []byte) (int, error) {
	err := error(nil)
	w.once.Do(func() {
		err = errForcedWrite
		close(w.failed)
	})
	if err != nil {
		return 0, err
	}
	return w.WriteCloser.Write(p)
}

// newFlushTestLogger returns a logger whose periodic flush never comes in the
// time of a test.
func newFlushTestLogger(t *testing.T) *FileAuditLogger {
	t.Helper()
	logger, err := NewFileAuditLogger(&Config{
		Enabled: true, LogPath: filepath.Join(t.TempDir(), "audit.log"), MaxSizeMB: 1,
		Format: "json", BufferSize: 10, FlushIntervalSeconds: 3600,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, logger.Close()) })
	return logger.(*FileAuditLogger)
}

// A queued event that could not be written fails every later Flush: callers
// that flush at the same time do not take the error from one another, and a
// later write that succeeds does not hide it.
func TestFileAuditLogger_FlushReportsAWriteThatFailedInTheBackground(t *testing.T) {
	logger := newFlushTestLogger(t)
	writer := &failingOnceWriter{WriteCloser: logger.writer, failed: make(chan struct{})}
	logger.writer = writer // no event yet, so nothing reads it

	require.NoError(t, logger.Log(t.Context(), newTestAuditEvent()), "the event is only queued")
	<-writer.failed
	require.NoError(t, logger.Log(t.Context(), newTestAuditEvent()))

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() { assert.ErrorContains(t, logger.Flush(), errForcedWrite.Error()) })
	}
	wg.Wait()
	assert.ErrorContains(t, logger.Flush(), errForcedWrite.Error())

	written, err := os.ReadFile(logger.logPath)
	require.NoError(t, err)
	assert.Contains(t, string(written), string(EventCertificateIssued), "the event after the lost one is written")
}

// The periodic drain keeps a failure for the next Flush too, and goes on with
// the events after it.
func TestFileAuditLogger_PeriodicDrainKeepsAFailure(t *testing.T) {
	logger := &FileAuditLogger{writer: &failingWriter{}, codec: DefaultCodec(), buffer: make(chan *AuditEvent, 2)}
	logger.buffer <- newTestAuditEvent()
	logger.buffer <- newTestAuditEvent()

	logger.drainBuffer()

	assert.Empty(t, logger.buffer)
	assert.ErrorContains(t, logger.drainBufferInternal(), errForcedWrite.Error())
}

// The system reports a failed sync once, so the logger keeps it.
func TestFileAuditLogger_FlushKeepsAFailedSync(t *testing.T) {
	logger := newFlushTestLogger(t)
	path := logger.logPath
	logger.logPath = os.DevNull // a device that cannot be synced
	require.ErrorContains(t, logger.Flush(), "failed to sync")

	logger.logPath = path
	assert.ErrorContains(t, logger.Flush(), "failed to sync")
}

// fillLogFile fills the log file of an idle logger up to left bytes below its
// size limit, with nothing synced.
func fillLogFile(t *testing.T, logger *FileAuditLogger, left int) {
	t.Helper()
	info, err := os.Stat(logger.logPath)
	require.NoError(t, err)
	fill := logger.config.MaxSizeMB<<20 - int(info.Size()) - left
	logger.mu.Lock()
	defer logger.mu.Unlock()
	_, err = logger.writer.Write(bytes.Repeat([]byte("x"), fill))
	require.NoError(t, err)
}

// A file is whole on disk when the writer rotates it out, also when only the
// newline of an event no longer fits in it.
func TestFileAuditLogger_FileIsSyncedBeforeItsRotation(t *testing.T) {
	event := newTestAuditEvent()
	data, err := DefaultCodec().Marshal(event)
	require.NoError(t, err)
	for name, left := range map[string]int{"the event does not fit": len(data) - 1, "its newline does not fit": len(data)} {
		t.Run(name, func(t *testing.T) {
			logger := newFlushTestLogger(t)
			require.NoError(t, logger.Log(t.Context(), newTestAuditEvent()))
			require.NoError(t, logger.Flush())
			fillLogFile(t, logger, left)
			var synced []os.FileInfo
			logger.mu.Lock()
			logger.syncFile = func(f *os.File) error {
				info, err := f.Stat()
				synced = append(synced, info)
				return errors.Join(err, f.Sync())
			}
			logger.mu.Unlock()

			require.NoError(t, logger.Log(t.Context(), event))
			require.NoError(t, logger.Flush())

			files, err := filepath.Glob(filepath.Join(filepath.Dir(logger.logPath), "audit-*.log"))
			require.NoError(t, err)
			require.Len(t, files, 1, "the file is rotated once")
			rotated, err := os.Stat(files[0])
			require.NoError(t, err)
			logger.mu.Lock()
			defer logger.mu.Unlock()
			require.GreaterOrEqual(t, len(synced), 2)
			require.True(t, os.SameFile(rotated, synced[len(synced)-2]), "the rotated file is synced")
			assert.Equal(t, rotated.Size(), synced[len(synced)-2].Size(), "nothing is written to it after its sync")
			current, err := os.Stat(logger.logPath)
			require.NoError(t, err)
			assert.True(t, os.SameFile(current, synced[len(synced)-1]), "Flush syncs the new file")
		})
	}
}

// A sync that fails before a rotation fails every later Flush, though the new
// file can be synced, and the event is still written.
func TestFileAuditLogger_FailedSyncBeforeRotationIsKept(t *testing.T) {
	logger := newFlushTestLogger(t)
	require.NoError(t, logger.Log(t.Context(), newTestAuditEvent()))
	require.NoError(t, logger.Flush())
	fillLogFile(t, logger, 1)
	failed := false
	logger.mu.Lock()
	logger.syncFile = func(f *os.File) error {
		if !failed {
			failed = true
			return errForcedWrite
		}
		return f.Sync()
	}
	logger.mu.Unlock()

	require.NoError(t, logger.Log(t.Context(), newTestAuditEvent()))

	assert.ErrorContains(t, logger.Flush(), errForcedWrite.Error())
	assert.ErrorContains(t, logger.Flush(), errForcedWrite.Error())
	written, err := os.ReadFile(logger.logPath)
	require.NoError(t, err)
	assert.Contains(t, string(written), string(EventCertificateIssued))
	assert.NotContains(t, string(written), "xxx", "the event is in the new file")
}

// A Flush that passed the closed check just before Close ends, and writes
// nothing.
func TestFileAuditLogger_FlushDuringCloseReturns(t *testing.T) {
	logger := newFlushTestLogger(t)
	require.NoError(t, logger.Close())
	logger.closed.Store(false)
	defer logger.closed.Store(true)

	flushed := make(chan error, 1)
	go func() { flushed <- logger.Flush() }()
	select {
	case err := <-flushed:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("Flush did not return after Close")
	}
	written, err := os.ReadFile(logger.logPath)
	require.NoError(t, err)
	assert.Empty(t, written)
}
