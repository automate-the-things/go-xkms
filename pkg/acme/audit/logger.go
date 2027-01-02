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

// defaultRotationMB is the size lumberjack rotates at when none is configured.
const defaultRotationMB = 100

// FileAuditLogger implements AuditLogger with file-based storage and rotation
type FileAuditLogger struct {
	config      *Config
	writer      io.WriteCloser
	codec       Codec
	buffer      chan *AuditEvent
	flushTicker *time.Ticker
	flushChan   chan chan error // Channel to request flush operations
	// procDone is closed by processEvents on exit. Flush selects on it so a
	// flush requested after the processor has stopped drains directly,
	// while a flush during normal operation always goes THROUGH the
	// processor. Draining concurrently with a live processor would let two
	// goroutines pull from buffer and write in nondeterministic order,
	// breaking the append-order guarantee the query layer depends on for
	// non-overlapping pages.
	procDone chan struct{}
	closed   atomic.Bool
	wg       sync.WaitGroup
	mu       sync.Mutex
	// lostErrMu guards lostErr and lostCount: the first error the background
	// writer met since the last Flush, and how many events it could not
	// write. Log had already returned for them, so Flush reports them.
	lostErrMu sync.Mutex
	lostErr   error
	lostCount int
	// closeMu guards the closed-check-then-send critical section in Log
	// against a concurrent Close. Log holds the read lock across the
	// closed check and the send to buffer (including the synchronous
	// writeEvent fallback), so a Close that is closing buffer cannot run
	// concurrently with a Log that is sending on it: Close only closes
	// buffer while holding the write lock, which excludes every reader.
	closeMu sync.RWMutex
	enabled bool
	logPath string // Store path for potential direct file operations
	// syncFile puts an open log file on disk; nil for (*os.File).Sync.
	syncFile func(*os.File) error
	// torn is set while the file ends in the middle of a record. The next
	// write then ends that line first. Guarded by mu.
	torn bool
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
	f, err := os.OpenFile(config.LogPath, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, caerrors.StorageFailureError("failed to create audit log file: %v", err)
	}
	torn, err := endsMidRecord(f)
	if err != nil {
		return nil, errors.Join(caerrors.StorageFailureError("failed to read the end of the audit log file: %v", err), f.Close())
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
		torn:        torn,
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

// Flush writes all buffered events and syncs the log file to disk. A nil error
// means that every event logged since the last Flush is in the file: an event
// the background writer took from the buffer and could not write is reported
// here, once, by the next Flush. Callers that each need the answer for their
// own event must not flush at the same time.
func (l *FileAuditLogger) Flush() error {
	if l.closed.Load() {
		return ErrLoggerClosed
	}

	// Send the flush request to the processor and wait for completion. We
	// deliberately do NOT fall back to draining directly while the
	// processor is alive: that raced the processor for buffer entries and
	// could persist records out of order (see procDone). If the processor
	// has already exited there is no concurrent reader, so a direct drain
	// is both safe and necessary to avoid blocking forever.
	doneChan := make(chan error, 1)
	var drainErr error
	select {
	case l.flushChan <- doneChan:
		drainErr = <-doneChan
	case <-l.procDone:
		drainErr = l.drainBufferSync()
	}
	writeErr := errors.Join(l.takeLostErr(), drainErr)

	// Acquire write mutex to ensure any in-progress write has completed
	// This is critical for the race where processEvents picked up an event
	// but hasn't finished writing it yet
	l.mu.Lock()
	defer l.mu.Unlock()

	// Now sync the writer to disk
	return errors.Join(writeErr, l.syncWriterLocked())
}

// lost keeps the error of an event the background writer could not write, for
// the next Flush.
func (l *FileAuditLogger) lost(err error) {
	l.lostErrMu.Lock()
	defer l.lostErrMu.Unlock()
	if l.lostErr == nil {
		l.lostErr = err
	}
	l.lostCount++
}

// takeLostErr returns what lost has kept since the last call, and forgets it.
func (l *FileAuditLogger) takeLostErr() error {
	l.lostErrMu.Lock()
	defer l.lostErrMu.Unlock()
	err, count := l.lostErr, l.lostCount
	l.lostErr, l.lostCount = nil, 0
	if err == nil {
		return nil
	}
	return fmt.Errorf("audit: %d events were not written or synced since the last flush, the first: %w", count, err)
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

	syncFile := l.syncFile
	if syncFile == nil {
		syncFile = (*os.File).Sync
	}
	if syncErr := syncFile(f); syncErr != nil {
		err = caerrors.StorageFailureError("failed to sync audit log file: %v", syncErr)
	}

	return err
}

// drainBufferSync drains the buffer synchronously (used as fallback)
func (l *FileAuditLogger) drainBufferSync() error {
	for {
		select {
		case event, ok := <-l.buffer:
			if !ok {
				// Close closed the buffer: nothing is left to write.
				return nil
			}
			if err := l.writeEvent(event); err != nil {
				return err
			}
		default:
			return nil
		}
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
	// Signal Flush that no concurrent buffer reader remains, so a late
	// flush drains directly instead of blocking on a dead processor.
	defer close(l.procDone)

	for {
		select {
		case event, ok := <-l.buffer:
			if !ok {
				// Channel closed, exit
				return
			}
			if err := l.writeEvent(event); err != nil {
				// Log error but continue processing
				fmt.Fprintf(os.Stderr, "audit: failed to write event: %v\n", err)
				l.lost(err)
			}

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
			if err := l.writeEvent(event); err != nil {
				fmt.Fprintf(os.Stderr, "audit: failed to write event during drain: %v\n", err)
				l.lost(err)
			}
		default:
			return
		}
	}
}

// drainBufferInternal drains the buffer and returns any error
func (l *FileAuditLogger) drainBufferInternal() error {
	for {
		select {
		case event, ok := <-l.buffer:
			if !ok {
				// Channel closed
				return nil
			}
			if err := l.writeEvent(event); err != nil {
				return err
			}
		default:
			return nil
		}
	}
}

// writeEvent writes a single event to the log file
func (l *FileAuditLogger) writeEvent(event *AuditEvent) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.writeEventLocked(event)
}

// writeEventLocked writes event as one line in one write (caller must hold
// mutex). The writer rotates the file only before a write, so the line is
// never split over two files. A write that stops midway leaves a line without
// an end; the next one ends it first, so that only the failed event is lost.
func (l *FileAuditLogger) writeEventLocked(event *AuditEvent) error {
	data, err := l.codec.Marshal(event)
	if err != nil {
		return caerrors.SerializationFailureError("audit: failed to marshal event: %v", err)
	}

	line := make([]byte, 0, len(data)+2)
	if l.torn {
		line = append(line, '\n')
	}
	line = append(line, data...)
	line = append(line, '\n')
	if err := l.syncBeforeRotationLocked(len(line)); err != nil {
		// The next Flush reports it: it would sync only the new file.
		l.lost(err)
	}

	n, err := l.writer.Write(line)
	if n > 0 {
		l.torn = n < len(line)
	}
	if err == nil && n < len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return caerrors.StorageFailureError("audit: failed to write event data: %v", err)
	}
	return nil
}

// syncBeforeRotationLocked syncs the log file when writing size more bytes
// makes the writer rotate it: a record whose Flush is still to come would
// otherwise be in a file that Flush no longer opens. The caller holds mu.
func (l *FileAuditLogger) syncBeforeRotationLocked(size int) error {
	if l.logPath == "" || l.config == nil {
		return nil
	}
	info, err := os.Stat(l.logPath)
	if errors.Is(err, os.ErrNotExist) {
		return nil // the writer creates it
	}
	if err != nil {
		return caerrors.StorageFailureError("failed to read the audit log file's size: %v", err)
	}
	limitMB := l.config.MaxSizeMB
	if limitMB <= 0 {
		limitMB = defaultRotationMB
	}
	if info.Size()+int64(size) < int64(limitMB)*1024*1024 {
		return nil
	}
	return l.syncWriterLocked()
}

// endsMidRecord reports whether the last record of f has no end, as a process
// that stopped during a write leaves it.
func endsMidRecord(f *os.File) (bool, error) {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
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
