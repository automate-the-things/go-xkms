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
	"slices"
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

// syncer is a writer that can sync what it wrote to disk.
type syncer interface {
	Sync() error
}

var _ syncer = (*rotatingFile)(nil)

// rotatingFile appends to the log file and rotates it by size. It holds the
// descriptor it writes to, so Sync reaches the file that took the last write,
// also when another file has its name by then. It is not safe for concurrent
// use.
type rotatingFile struct {
	// rotation renames a full file and compresses and deletes old ones. It
	// does not expose its descriptor, so no record is written through it.
	rotation *lumberjack.Logger
	// pruned is set once rotation has looked at the old files.
	pruned bool

	file *os.File // nil until the first write, and after Close
	size int64

	// unsynced are the directories that hold an entry made since the last
	// successful Sync.
	unsynced []string

	// openFile and syncDir reach the file system: os.OpenFile and the
	// function syncDir, unless a test lets them fail.
	openFile func(name string, flag int, perm os.FileMode) (*os.File, error)
	syncDir  func(dir string) error
}

// Write appends p, after a rotation when p would exceed the size limit.
func (r *rotatingFile) Write(p []byte) (int, error) {
	length, limit := int64(len(p)), int64(r.rotation.MaxSize)<<20
	if length > limit {
		return 0, fmt.Errorf("write length %d exceeds maximum file size %d", length, limit)
	}
	if r.file == nil {
		if err := r.open(); err != nil {
			return 0, err
		}
	}
	if r.size+length > limit {
		if err := r.rotate(); err != nil {
			return 0, err
		}
	} else if !r.pruned {
		// The first write of a rotation that has not opened its file yet
		// starts the removal of old files; an empty one adds nothing.
		_, err := r.rotation.Write(nil)
		if err := errors.Join(err, r.rotation.Close()); err != nil {
			return 0, err
		}
	}
	r.pruned = true

	n, err := r.file.Write(p)
	r.size += int64(n)
	return n, err
}

// Sync makes what was written durable: the file that took the last write, then
// the directories that got a new entry. It fails when that file was deleted.
func (r *rotatingFile) Sync() error {
	if r.file == nil {
		if err := r.open(); err != nil {
			return err
		}
	}
	if err := r.file.Sync(); err != nil {
		return err
	}
	info, err := r.file.Stat()
	if err != nil {
		return err
	}
	if unlinked(info) {
		return fmt.Errorf("%s was deleted: %w", r.rotation.Filename, os.ErrNotExist)
	}
	for len(r.unsynced) > 0 {
		if err := r.syncDir(r.unsynced[0]); err != nil {
			return fmt.Errorf("sync log directory: %w", err)
		}
		r.unsynced = r.unsynced[1:]
	}
	return nil
}

// Close closes the file. A later write opens it again.
func (r *rotatingFile) Close() error {
	if r.file == nil {
		return nil
	}
	file := r.file
	r.file = nil
	return file.Close()
}

// open opens the log file for appending only, and creates it when there is
// none.
func (r *rotatingFile) open() error {
	path := filepath.Clean(r.rotation.Filename)
	file, err := r.openFile(path, os.O_WRONLY|os.O_APPEND, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		if err := r.makeDir(filepath.Dir(path)); err != nil {
			return err
		}
		r.changed(filepath.Dir(path))
		file, err = r.openFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	}
	if err != nil {
		return err
	}
	info, err := file.Stat()
	if err != nil {
		return errors.Join(err, file.Close())
	}
	r.file, r.size = file, info.Size()
	return nil
}

// rotate moves the log file away and opens a new one.
func (r *rotatingFile) rotate() error {
	if err := r.Close(); err != nil {
		return err
	}
	r.changed(filepath.Dir(r.rotation.Filename))
	if err := errors.Join(r.rotation.Rotate(), r.rotation.Close()); err != nil {
		return err
	}
	return r.open()
}

// makeDir creates dir and the parents it lacks.
func (r *rotatingFile) makeDir(dir string) error {
	for missing := dir; missing != filepath.Dir(missing); missing = filepath.Dir(missing) {
		if _, err := os.Stat(missing); !errors.Is(err, os.ErrNotExist) {
			break
		}
		r.changed(filepath.Dir(missing))
	}
	return os.MkdirAll(dir, 0o750)
}

// changed notes that dir has an entry the next Sync must make durable.
func (r *rotatingFile) changed(dir string) {
	if !slices.Contains(r.unsynced, dir) {
		r.unsynced = append(r.unsynced, dir)
	}
}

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
	// closeMu guards the closed-check-then-send critical section in Log
	// against a concurrent Close. Log holds the read lock across the
	// closed check and the send to buffer (including the synchronous
	// writeEvent fallback), so a Close that is closing buffer cannot run
	// concurrently with a Log that is sending on it: Close only closes
	// buffer while holding the write lock, which excludes every reader.
	closeMu sync.RWMutex
	enabled bool
	// torn is set while the file ends in the middle of a record, or can end
	// there because its end could not be read. The next write then ends that
	// line first. Guarded by mu.
	torn bool
}

// NewFileAuditLogger creates a new file-based audit logger
func NewFileAuditLogger(config *Config) (AuditLogger, error) {
	return newFileAuditLogger(config, &rotatingFile{openFile: os.OpenFile, syncDir: syncDir})
}

// newFileAuditLogger creates a file-based audit logger that writes to writer,
// which it points at the log file of config.
func newFileAuditLogger(config *Config, writer *rotatingFile) (AuditLogger, error) {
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

	// Configure lumberjack for log rotation
	writer.rotation = &lumberjack.Logger{
		Filename:   config.LogPath,
		MaxSize:    config.MaxSizeMB,
		MaxAge:     config.MaxAgeDays,
		MaxBackups: config.MaxBackups,
		Compress:   config.Compress,
		LocalTime:  false, // Use UTC
	}

	// Ensure the log directory exists
	if err := writer.makeDir(filepath.Dir(config.LogPath)); err != nil {
		return nil, caerrors.StorageFailureError("failed to create audit log directory: %v", err)
	}

	// Create the log file immediately to ensure it exists at the specified path
	if err := writer.open(); err != nil {
		return nil, caerrors.StorageFailureError("failed to create audit log file: %v", err)
	}
	torn := writer.endsMidRecord()
	if err := writer.Close(); err != nil {
		return nil, caerrors.StorageFailureError("failed to close audit log file after creation: %v", err)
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

// Flush ensures all buffered events are written to disk
func (l *FileAuditLogger) Flush() error {
	// Held until the sync is done, so that Close cannot close the writer
	// before it (see closeMu).
	l.closeMu.RLock()
	defer l.closeMu.RUnlock()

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
	select {
	case l.flushChan <- doneChan:
		if err := <-doneChan; err != nil {
			return err
		}
	case <-l.procDone:
		if err := l.drainBufferSync(); err != nil {
			return err
		}
	}

	// Acquire write mutex to ensure any in-progress write has completed
	// This is critical for the race where processEvents picked up an event
	// but hasn't finished writing it yet
	l.mu.Lock()
	defer l.mu.Unlock()

	// Now sync the writer to disk
	return l.syncWriterLocked()
}

// syncWriterLocked syncs what the writer wrote to disk (caller must hold mutex)
func (l *FileAuditLogger) syncWriterLocked() error {
	writer, ok := l.writer.(syncer)
	if !ok {
		return caerrors.StorageFailureError("failed to sync audit log file: a %T cannot sync", l.writer)
	}
	if err := writer.Sync(); err != nil {
		return caerrors.StorageFailureError("failed to sync audit log file: %v", err)
	}
	return nil
}

// drainBufferSync drains the buffer synchronously (used as fallback)
func (l *FileAuditLogger) drainBufferSync() error {
	for {
		select {
		case event := <-l.buffer:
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

// endsMidRecord reports whether the last record of the file open has just
// opened has no end, as a process that stopped during a write leaves it. A log
// whose end cannot be read counts as one: a process may be allowed only to
// append, and an empty line in the log is no record.
func (r *rotatingFile) endsMidRecord() bool {
	if r.size == 0 {
		return false
	}
	f, err := r.openFile(filepath.Clean(r.rotation.Filename), os.O_RDONLY, 0)
	if err != nil {
		return true
	}
	last := make([]byte, 1)
	_, err = f.ReadAt(last, r.size-1)
	return errors.Join(err, f.Close()) != nil || last[0] != '\n'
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
