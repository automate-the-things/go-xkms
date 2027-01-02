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

package audit

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errNoSpace = errors.New("no space left on device")

// fullDisk is a writer that refuses every write.
type fullDisk struct{}

func (fullDisk) Write([]byte) (int, error) { return 0, errNoSpace }
func (fullDisk) Close() error              { return nil }

// ackLogger returns a file logger on a file of its own. A writer that is not
// nil takes the place of the file's.
func ackLogger(t *testing.T, writer io.WriteCloser) (*FileAuditLogger, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "audit.log")
	created, err := NewFileAuditLogger(&Config{Enabled: true, LogPath: path, FlushIntervalSeconds: 3600})
	require.NoError(t, err)
	logger, ok := created.(*FileAuditLogger)
	require.True(t, ok)
	if writer != nil {
		logger.mu.Lock()
		logger.writer = writer
		logger.mu.Unlock()
	}
	t.Cleanup(func() { assert.NoError(t, logger.Close()) })
	return logger, path
}

// ackEvent returns a valid event without a timestamp.
func ackEvent(actor string) *AuditEvent {
	return &AuditEvent{EventType: EventAdmissionDecided, Actor: actor, Resource: "order:7", Action: "admit", Result: ResultSuccess}
}

// linesOf returns the lines of the file at path.
func linesOf(t *testing.T, path string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err)
	return strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
}

func TestLogAcknowledged_WrittenOnReturn(t *testing.T) {
	logger, path := ackLogger(t, nil)
	ctx := ContextWithUserAgent(ContextWithSourceIP(ContextWithRequestID(context.Background(), "r1"), "192.0.2.1"), "agent")
	event := ackEvent("account:3")

	require.NoError(t, LogAcknowledged(ctx, logger, event))

	lines := linesOf(t, path)
	require.Len(t, lines, 1)
	var written AuditEvent
	require.NoError(t, DefaultCodec().Unmarshal([]byte(lines[0]), &written))
	assert.Equal(t, "account:3", written.Actor)
	assert.Equal(t, "r1", written.RequestID)
	assert.Equal(t, "192.0.2.1", written.SourceIP)
	assert.Equal(t, "agent", written.UserAgent)
	assert.False(t, written.Timestamp.IsZero())
	assert.Equal(t, ackEvent("account:3"), event, "the caller's event stays as it was")
}

func TestLogAcknowledged_KeepsWhatTheEventSays(t *testing.T) {
	logger, path := ackLogger(t, nil)
	event := ackEvent("account:3")
	event.RequestID, event.SourceIP, event.UserAgent = "own", "192.0.2.2", "own-agent"
	event.Timestamp = time.Unix(1, 0).UTC()
	ctx := ContextWithUserAgent(ContextWithSourceIP(ContextWithRequestID(context.Background(), "r1"), "192.0.2.1"), "agent")

	require.NoError(t, LogAcknowledged(ctx, logger, event))

	var written AuditEvent
	require.NoError(t, DefaultCodec().Unmarshal([]byte(linesOf(t, path)[0]), &written))
	assert.Equal(t, *event, written)
}

// TestLogAcknowledged_WriteFails: where Log answers nil once the event is
// queued, LogAcknowledged returns the failure of the write.
func TestLogAcknowledged_WriteFails(t *testing.T) {
	logger, _ := ackLogger(t, fullDisk{})
	require.NoError(t, logger.Log(context.Background(), ackEvent("account:1")))

	err := LogAcknowledged(context.Background(), logger, ackEvent("account:2"))

	require.ErrorContains(t, err, errNoSpace.Error())
}

func TestLogAcknowledged_SyncFails(t *testing.T) {
	logger, path := ackLogger(t, nil)
	require.NoError(t, logger.LogAcknowledged(context.Background(), ackEvent("account:1")))
	require.NoError(t, os.Remove(path))

	require.Error(t, LogAcknowledged(context.Background(), logger, ackEvent("account:2")))
}

func TestLogAcknowledged_Refusals(t *testing.T) {
	logger, path := ackLogger(t, nil)
	closed, _ := ackLogger(t, nil)
	require.NoError(t, closed.Close())
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	var nilLogger *FileAuditLogger

	for name, tc := range map[string]struct {
		ctx    context.Context
		logger AuditLogger
		event  *AuditEvent
		want   error
	}{
		"no logger":       {context.Background(), nil, ackEvent("a"), ErrNoTrail},
		"nil pointer":     {context.Background(), nilLogger, ackEvent("a"), ErrNoTrail},
		"disabled":        {context.Background(), NewNoOpLogger(), ackEvent("a"), ErrNoTrail},
		"only queues":     {context.Background(), &queueOnly{}, ackEvent("a"), ErrNotAcknowledged},
		"closed":          {context.Background(), closed, ackEvent("a"), ErrLoggerClosed},
		"context ended":   {ended, logger, ackEvent("a"), context.Canceled},
		"nil event":       {context.Background(), logger, nil, nil},
		"event not valid": {context.Background(), logger, ackEvent(""), nil},
	} {
		t.Run(name, func(t *testing.T) {
			err := LogAcknowledged(tc.ctx, tc.logger, tc.event)
			require.Error(t, err)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
			}
		})
	}
	require.Error(t, logger.LogAcknowledged(context.Background(), nil))
	assert.Equal(t, []string{""}, linesOf(t, path))
}

// queueOnly is a logger that takes events and cannot say what became of them.
type queueOnly struct{ NoOpLogger }

func (*queueOnly) Enabled() bool { return true }

// TestLogAcknowledged_Concurrent mixes both ways to write with Close: each
// acknowledged event is one whole line of the file.
func TestLogAcknowledged_Concurrent(t *testing.T) {
	logger, path := ackLogger(t, nil)
	var wg sync.WaitGroup
	var mu sync.Mutex
	acknowledged := 0
	for range 32 {
		wg.Add(2)
		go func() {
			defer wg.Done()
			err := LogAcknowledged(context.Background(), logger, ackEvent("acknowledged"))
			if err != nil {
				assert.ErrorIs(t, err, ErrLoggerClosed)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			acknowledged++
		}()
		go func() {
			defer wg.Done()
			if err := logger.Log(context.Background(), ackEvent("queued")); err != nil {
				assert.ErrorIs(t, err, ErrLoggerClosed)
			}
		}()
	}
	require.NoError(t, LogAcknowledged(context.Background(), logger, ackEvent("acknowledged")))
	require.NoError(t, logger.Close())
	wg.Wait()

	found := 0
	for _, line := range linesOf(t, path) {
		var event AuditEvent
		require.NoError(t, DefaultCodec().Unmarshal([]byte(line), &event))
		if event.Actor == "acknowledged" {
			found++
		}
	}
	assert.Equal(t, acknowledged+1, found)
}

// TestLogAcknowledged_RotationBoundary: an event that fits in the file only
// without its newline goes whole into the next file, which is the one synced.
func TestLogAcknowledged_RotationBoundary(t *testing.T) {
	const maxSize = 1 << 20 // MaxSizeMB: 1
	path := filepath.Join(t.TempDir(), "audit.log")
	event := ackEvent("account:3")
	event.Timestamp = time.Unix(1, 0).UTC()
	data, err := DefaultCodec().Marshal(event)
	require.NoError(t, err)

	first := ackEvent("account:1")
	first.Timestamp = event.Timestamp
	firstData, err := DefaultCodec().Marshal(first)
	require.NoError(t, err)
	// Blank lines fill the file so that the first event and the second
	// without its newline end exactly at the limit.
	padding := strings.Repeat("\n", maxSize-len(firstData)-1-len(data))
	require.NoError(t, os.WriteFile(path, []byte(padding), 0o600))

	logger, err := NewFileAuditLogger(&Config{Enabled: true, LogPath: path, MaxSizeMB: 1, FlushIntervalSeconds: 3600})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, logger.Close()) })
	require.NoError(t, LogAcknowledged(context.Background(), logger, first))
	require.NoError(t, LogAcknowledged(context.Background(), logger, event))

	live, err := os.ReadFile(filepath.Clean(path))
	require.NoError(t, err)
	assert.Equal(t, string(data)+"\n", string(live))
}

// rotatingDisk keeps an acknowledged event in the live file and moves the live
// file away for any other, as a rotation does.
type rotatingDisk struct{ path string }

func (d *rotatingDisk) Write(p []byte) (int, error) {
	if strings.Contains(string(p), "acknowledged") {
		return len(p), os.WriteFile(d.path, p, 0o600)
	}
	if err := os.Rename(d.path, d.path+".rotated"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, err
	}
	return len(p), nil
}

func (*rotatingDisk) Close() error { return nil }

// TestLogAcknowledged_NoWriteBeforeTheSync: no other event is written between
// an acknowledged event and its sync, so the sync reaches the file that holds
// it.
func TestLogAcknowledged_NoWriteBeforeTheSync(t *testing.T) {
	disk := &rotatingDisk{}
	logger, path := ackLogger(t, nil)
	logger.mu.Lock()
	original := logger.writer
	disk.path = path
	logger.writer = disk
	logger.mu.Unlock()
	require.NoError(t, original.Close())

	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					assert.NoError(t, logger.writeEvent(ackEvent("other")))
				}
			}
		}()
	}
	failed := 0
	for range 50 {
		if err := LogAcknowledged(context.Background(), logger, ackEvent("acknowledged")); err != nil {
			failed++
		}
	}
	close(stop)
	wg.Wait()
	assert.Zero(t, failed, "a sync missed the file of its event")
}

// tearingDisk writes half of what it gets and returns err, limit times. After
// that it writes everything.
type tearingDisk struct {
	*os.File
	limit int
	err   error
}

func (d *tearingDisk) Write(p []byte) (int, error) {
	if d.limit == 0 {
		return d.File.Write(p)
	}
	d.limit--
	n, err := d.File.Write(p[:len(p)/2])
	return n, errors.Join(err, d.err)
}

// actorsOf returns the actors of the events a query of the trail at path
// finds, newest first.
func actorsOf(t *testing.T, path string) []string {
	t.Helper()
	querier, err := NewFileQuerier(&Config{Enabled: true, LogPath: path})
	require.NoError(t, err)
	found, err := querier.Query(context.Background(), Query{})
	require.NoError(t, err)
	actors := make([]string, 0, len(found.Events))
	for _, event := range found.Events {
		actors = append(actors, event.Actor)
	}
	return actors
}

// TestLogAcknowledged_AfterATornWrite: an event written after one that was
// written in part is a record of its own.
func TestLogAcknowledged_AfterATornWrite(t *testing.T) {
	for name, tc := range map[string]struct {
		limit int
		err   error
		want  error
	}{
		"write fails":       {1, errNoSpace, errNoSpace},
		"write fails twice": {2, errNoSpace, errNoSpace},
		"write is short":    {1, nil, io.ErrShortWrite},
	} {
		t.Run(name, func(t *testing.T) {
			file, err := os.OpenFile(filepath.Join(t.TempDir(), "audit.log"), os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o600)
			require.NoError(t, err)
			logger, _ := ackLogger(t, &tearingDisk{File: file, limit: tc.limit, err: tc.err})
			logger.mu.Lock()
			logger.logPath = file.Name()
			logger.mu.Unlock()

			for range tc.limit {
				err := LogAcknowledged(context.Background(), logger, ackEvent("torn"))
				require.ErrorContains(t, err, tc.want.Error())
			}
			require.NoError(t, LogAcknowledged(context.Background(), logger, ackEvent("account:2")))
			require.NoError(t, LogAcknowledged(context.Background(), logger, ackEvent("account:3")))

			assert.Equal(t, []string{"account:3", "account:2"}, actorsOf(t, file.Name()))
		})
	}
}

// TestLogAcknowledged_AfterATornFile: a record a former process wrote in part
// does not take the first record of this one with it.
func TestLogAcknowledged_AfterATornFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.log")
	require.NoError(t, os.WriteFile(path, []byte(`{"timestamp":"2026-01-0`), 0o600))
	logger, err := NewFileAuditLogger(&Config{Enabled: true, LogPath: path, FlushIntervalSeconds: 3600})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, logger.Close()) })

	require.NoError(t, LogAcknowledged(context.Background(), logger, ackEvent("account:2")))

	assert.Equal(t, []string{"account:2"}, actorsOf(t, path))
}
