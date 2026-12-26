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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/jeremyhahn/go-codec"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/vmihailenco/msgpack/v5"
	"gopkg.in/natefinch/lumberjack.v2"
)

// Codec provides serialization/deserialization for audit events.
type Codec interface {
	Marshal(v any) ([]byte, error)
	Unmarshal(data []byte, v any) error
	Type() codec.Type
}

// auditCodec implements Codec using go-codec.
type auditCodec struct {
	codecType codec.Type
}

// NewCodec creates a new Codec with the specified type.
func NewCodec(codecType codec.Type) Codec {
	return &auditCodec{codecType: codecType}
}

// DefaultCodec returns a JSON codec.
func DefaultCodec() Codec {
	return &auditCodec{codecType: codec.JSON}
}

func (c *auditCodec) Marshal(v any) ([]byte, error) {
	switch c.codecType {
	case codec.JSON:
		return json.Marshal(v)
	case codec.CBOR:
		return cbor.Marshal(v)
	case codec.MsgPack:
		return msgpack.Marshal(v)
	default:
		return json.Marshal(v)
	}
}

func (c *auditCodec) Unmarshal(data []byte, v any) error {
	switch c.codecType {
	case codec.JSON:
		return json.Unmarshal(data, v)
	case codec.CBOR:
		return cbor.Unmarshal(data, v)
	case codec.MsgPack:
		return msgpack.Unmarshal(data, v)
	default:
		return json.Unmarshal(data, v)
	}
}

func (c *auditCodec) Type() codec.Type {
	return c.codecType
}

// syncer is an interface for types that support syncing to disk
type syncer interface {
	Sync() error
}

// compile-time check to silence unused warning (interface reserved for future use)
var _ syncer = (*os.File)(nil)

// FileAuditLogger implements AuditLogger with file-based storage and rotation
type FileAuditLogger struct {
	config      *Config
	writer      io.WriteCloser
	codec       Codec
	buffer      chan *AuditEvent
	flushTicker *time.Ticker
	flushChan   chan chan error // Channel to request flush operations
	// procDone is closed by processEvents on exit, which it does only when
	// buffer is closed and empty: a Flush that finds it closed has nothing
	// to drain. Every other Flush goes THROUGH the processor. Draining
	// concurrently with a live processor would let two goroutines pull from
	// buffer and write in nondeterministic order, breaking the append-order
	// guarantee the query layer depends on for non-overlapping pages.
	procDone chan struct{}
	// lostErr is the first failure to put a queued event on disk, after Log
	// had already returned nil for it. mu guards it. It is never cleared:
	// the event stays missing, and nobody can tell which Flush is the one
	// that still has to hear of it.
	lostErr error
	closed  atomic.Bool
	wg      sync.WaitGroup
	mu      sync.Mutex
	// closeMu guards the closed-check-then-send critical section in Log
	// against a concurrent Close. Log holds the read lock across the
	// closed check and the send to buffer (including the synchronous
	// writeEvent fallback), so a Close that is closing buffer cannot run
	// concurrently with a Log that is sending on it: Close only closes
	// buffer while holding the write lock, which excludes every reader.
	closeMu sync.RWMutex
	enabled bool
	logPath string // Store path for potential direct file operations
	// syncFile is (*os.File).Sync; mu guards it.
	syncFile func(*os.File) error
}

// NewFileAuditLogger creates a new file-based audit logger
func NewFileAuditLogger(config *Config) (AuditLogger, error) {
	if config == nil {
		return nil, caerrors.MalformedError("audit: config cannot be nil")
	}

	if err := config.Validate(); err != nil {
		return nil, caerrors.MalformedError("audit: invalid config: %v", err)
	}

	if !config.Enabled {
		return NewNoOpLogger(), nil
	}

	// Make the log path absolute to avoid path resolution issues
	absLogPath, err := filepath.Abs(config.LogPath)
	if err != nil {
		return nil, caerrors.InternalServerError("failed to resolve absolute log path: %v", err)
	}
	config.LogPath = absLogPath

	// Ensure the log directory exists
	logDir := filepath.Dir(config.LogPath)
	if err := os.MkdirAll(logDir, 0750); err != nil {
		return nil, caerrors.StorageFailureError("failed to create audit log directory: %v", err)
	}

	// Create the log file immediately to ensure it exists at the specified path
	f, err := os.OpenFile(config.LogPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to create audit log file: %v", err)
	}
	if err := f.Close(); err != nil {
		return nil, caerrors.StorageFailureError("failed to close audit log file after creation: %v", err)
	}

	// Configure lumberjack for log rotation
	writer := &lumberjack.Logger{
		Filename:   config.LogPath,
		MaxSize:    config.MaxSizeMB,
		MaxAge:     config.MaxAgeDays,
		MaxBackups: config.MaxBackups,
		Compress:   config.Compress,
		LocalTime:  false, // Use UTC
	}

	logger := &FileAuditLogger{
		config:      config,
		writer:      writer,
		codec:       DefaultCodec(),
		buffer:      make(chan *AuditEvent, config.BufferSize),
		flushTicker: time.NewTicker(time.Duration(config.FlushIntervalSeconds) * time.Second),
		flushChan:   make(chan chan error),
		procDone:    make(chan struct{}),
		enabled:     true,
		logPath:     config.LogPath,
		syncFile:    (*os.File).Sync,
	}

	// Start background writer goroutine
	logger.wg.Add(1)
	go logger.processEvents()

	return logger, nil
}

// Log records an audit event
func (l *FileAuditLogger) Log(ctx context.Context, event *AuditEvent) error {
	l.closeMu.RLock()
	defer l.closeMu.RUnlock()

	if l.closed.Load() {
		return ErrLoggerClosed
	}

	if event == nil {
		return caerrors.MalformedError("audit: event cannot be nil")
	}

	// Set timestamp if not already set
	if event.Timestamp.IsZero() {
		event.Timestamp = getCurrentTime()
	}

	// Validate event
	if err := event.Validate(); err != nil {
		return caerrors.MalformedError("audit: invalid event: %v", err)
	}

	// Try to send to buffer with context timeout
	select {
	case l.buffer <- event:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		// Buffer is full, write synchronously to avoid dropping the event
		return l.writeEvent(event)
	}
}

// LogWithContext logs an event with context extraction
func (l *FileAuditLogger) LogWithContext(
	ctx context.Context,
	eventType EventType,
	actor, resource, action string,
	result Result,
	details map[string]interface{}) error {

	event := &AuditEvent{
		Timestamp: getCurrentTime(),
		EventType: eventType,
		Actor:     actor,
		Resource:  resource,
		Action:    action,
		Result:    result,
		Details:   details,
	}

	// Extract context values if available
	if requestID := extractRequestID(ctx); requestID != "" {
		event.RequestID = requestID
	}
	if sourceIP := extractSourceIP(ctx); sourceIP != "" {
		event.SourceIP = sourceIP
	}
	if userAgent := extractUserAgent(ctx); userAgent != "" {
		event.UserAgent = userAgent
	}

	return l.Log(ctx, event)
}

// Flush waits until every event queued before the call is on disk, in the
// current log file or in one that has been rotated out, which is synced before
// its rotation. Neither the directory is synced, nor with Config.Compress the
// compressed copy that replaces a rotated file. The error is also that of a
// write that failed before the call: once an event is lost, every later Flush
// fails, so no caller takes the failure from another.
func (l *FileAuditLogger) Flush() error {
	if l.closed.Load() {
		return ErrLoggerClosed
	}

	// Send the flush request to the processor and wait for completion. We
	// never drain here: that would race the processor for buffer entries
	// and could persist records out of order (see procDone).
	doneChan := make(chan error, 1)
	select {
	case l.flushChan <- doneChan:
		if err := <-doneChan; err != nil {
			return err
		}
	case <-l.procDone:
	}

	// Acquire write mutex to ensure any in-progress write has completed
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.lostErr != nil {
		return l.lostErr
	}

	// Now sync the writer to disk
	return l.syncWriterLocked()
}

// syncWriterLocked syncs the writer to disk (caller must hold mutex)
func (l *FileAuditLogger) syncWriterLocked() (err error) {
	// Try to open the file directly and sync it to ensure OS buffers are flushed
	// This addresses potential race conditions in tests where file reads happen
	// immediately after flush
	if l.logPath == "" {
		return nil
	}

	f, openErr := os.OpenFile(l.logPath, os.O_RDWR, 0600)
	if openErr != nil {
		// The audit log file is expected to exist (NewFileAuditLogger
		// creates it); failing to reopen it for the sync is a real,
		// actionable failure, not a degraded mode to fall silent on.
		return caerrors.StorageFailureError("failed to reopen audit log file for sync: %v", openErr)
	}
	defer func() {
		if closeErr := f.Close(); closeErr != nil {
			err = errors.Join(err, caerrors.StorageFailureError("failed to close audit log file after sync: %v", closeErr))
		}
	}()

	if syncErr := l.syncFile(f); syncErr != nil {
		err = caerrors.StorageFailureError("failed to sync audit log file: %v", syncErr)
		// The system reports a failed sync once: the next one can succeed
		// without the data this one lost.
		l.keepLostLocked(err)
	}

	return err
}

// keepLostLocked keeps err for every later Flush, unless an earlier failure is
// already kept (caller must hold mutex)
func (l *FileAuditLogger) keepLostLocked(err error) {
	if l.lostErr == nil {
		l.lostErr = err
	}
}

// Close flushes remaining events and closes the logger
func (l *FileAuditLogger) Close() error {
	// Take the write lock before touching closed/buffer: this excludes
	// every in-flight Log call (each holds the read lock across its
	// closed-check and send), so no goroutine can be sending on buffer
	// when it is closed below.
	l.closeMu.Lock()
	if !l.closed.CompareAndSwap(false, true) {
		l.closeMu.Unlock()
		return nil // Already closed
	}

	// Stop the flush ticker
	l.flushTicker.Stop()

	// Close the buffer channel to signal the processor to stop
	close(l.buffer)
	l.closeMu.Unlock()

	// Wait for the processor to finish. The processor drains any events
	// still buffered before it returns, so everything sent prior to
	// Close is still flushed to disk.
	l.wg.Wait()

	// Close the writer
	if l.writer != nil {
		return l.writer.Close()
	}

	return nil
}

// Enabled returns true if audit logging is enabled
func (l *FileAuditLogger) Enabled() bool {
	return l.enabled
}

// processEvents runs in a background goroutine to process buffered events
func (l *FileAuditLogger) processEvents() {
	defer l.wg.Done()
	// Signal Flush that the buffer is closed and empty, so a late flush goes
	// on to the sync instead of blocking on a dead processor.
	defer close(l.procDone)

	for {
		select {
		case event, ok := <-l.buffer:
			if !ok {
				// Channel closed, exit
				return
			}
			l.writeQueued(event)

		case doneChan := <-l.flushChan:
			// Flush request received - drain buffer and signal completion
			err := l.drainBufferInternal()
			doneChan <- err

		case <-l.flushTicker.C:
			// Periodic flush - drain any pending events
			if !l.closed.Load() {
				l.drainBuffer()
			}
		}
	}
}

// drainBuffer writes all buffered events to disk
func (l *FileAuditLogger) drainBuffer() {
	for {
		select {
		case event, ok := <-l.buffer:
			if !ok {
				// Channel closed
				return
			}
			l.writeQueued(event)
		default:
			return
		}
	}
}

// drainBufferInternal drains the buffer and returns the error of the first
// queued event that was lost, in this drain or before it
func (l *FileAuditLogger) drainBufferInternal() error {
	l.drainBuffer()
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.lostErr
}

// writeQueued writes an event taken from the buffer. Its Log has returned, so
// a failure is kept for Flush, and the next event is still written.
func (l *FileAuditLogger) writeQueued(event *AuditEvent) {
	if err := l.writeEvent(event); err != nil {
		fmt.Fprintf(os.Stderr, "audit: failed to write event: %v\n", err)
		l.mu.Lock()
		defer l.mu.Unlock()
		l.keepLostLocked(err)
	}
}

// writeEvent writes a single event to the log file
func (l *FileAuditLogger) writeEvent(event *AuditEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	data, err := l.codec.Marshal(event)
	if err != nil {
		return caerrors.SerializationFailureError("audit: failed to marshal event: %v", err)
	}

	// Write data with newline for JSON-lines format (each event on its own line)
	if err := l.writeLocked(data); err != nil {
		return caerrors.StorageFailureError("audit: failed to write event data: %v", err)
	}
	if err := l.writeLocked([]byte("\n")); err != nil {
		return caerrors.StorageFailureError("audit: failed to write event newline: %v", err)
	}

	return nil
}

// writeLocked gives p to the writer (caller must hold mutex). When p does not
// fit in the log file, the writer closes that file unsynced and renames it, out
// of reach of the sync of a later Flush, so the file is synced first. A sync
// that fails is kept for Flush, and p is still written.
func (l *FileAuditLogger) writeLocked(p []byte) error {
	if l.logPath != "" && !l.fitsLocked(len(p)) {
		if err := l.syncWriterLocked(); err != nil {
			fmt.Fprintf(os.Stderr, "audit: failed to sync the log file before its rotation: %v\n", err)
			l.keepLostLocked(err)
		}
	}
	_, err := l.writer.Write(p)
	return err
}

// fitsLocked reports whether the writer adds n bytes to the log file without a
// rotation. It is false when that cannot be told (caller must hold mutex).
func (l *FileAuditLogger) fitsLocked(n int) bool {
	info, err := os.Stat(l.logPath)
	return err == nil && info.Size()+int64(n) < int64(l.config.MaxSizeMB)<<20
}

// Context key types for extracting values from context.Context
type contextKey string

const (
	requestIDKey contextKey = "requestID"
	sourceIPKey  contextKey = "sourceIP"
	userAgentKey contextKey = "userAgent"
)

// ContextWithRequestID adds a request ID to the context
func ContextWithRequestID(ctx context.Context, requestID string) context.Context {
	return context.WithValue(ctx, requestIDKey, requestID)
}

// ContextWithSourceIP adds a source IP to the context
func ContextWithSourceIP(ctx context.Context, sourceIP string) context.Context {
	return context.WithValue(ctx, sourceIPKey, sourceIP)
}

// ContextWithUserAgent adds a user agent to the context
func ContextWithUserAgent(ctx context.Context, userAgent string) context.Context {
	return context.WithValue(ctx, userAgentKey, userAgent)
}

// extractRequestID extracts the request ID from context
func extractRequestID(ctx context.Context) string {
	if v := ctx.Value(requestIDKey); v != nil {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

// extractSourceIP extracts the source IP from context
func extractSourceIP(ctx context.Context) string {
	if v := ctx.Value(sourceIPKey); v != nil {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

// extractUserAgent extracts the user agent from context
func extractUserAgent(ctx context.Context) string {
	if v := ctx.Value(userAgentKey); v != nil {
		if str, ok := v.(string); ok {
			return str
		}
	}
	return ""
}

// getCurrentTime returns the current time in UTC
// This is a separate function to enable testing with mocked time
var getCurrentTime = func() time.Time {
	return time.Now().UTC()
}
