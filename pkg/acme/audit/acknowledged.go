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
	"reflect"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

var (
	// ErrNoTrail is returned when an event must be written and the audit
	// logger is nil or disabled.
	ErrNoTrail = errors.New("audit: no enabled audit trail")

	// ErrNotAcknowledged is returned when an event must be written and the
	// audit logger cannot report the result of the write.
	ErrNotAcknowledged = errors.New("audit: logger does not acknowledge writes")
)

// AcknowledgedLogger is an AuditLogger that can also report the result of one
// event's own write. Log need not: it may return once the event is queued.
type AcknowledgedLogger interface {
	AuditLogger

	// LogAcknowledged writes event and returns once it is durably stored. Nil
	// means that this event is durably stored, not only queued or written. A
	// failed write, sync or commit is returned to the caller.
	LogAcknowledged(ctx context.Context, event *AuditEvent) error
}

var _ AcknowledgedLogger = (*FileAuditLogger)(nil)

// LogAcknowledged writes event to logger and returns nil only when event
// itself is durably stored. It is for an event an operation must not go on without.
// A request ID, source IP or user agent that event leaves out is taken from
// ctx, as LogWithContext does; event is not changed.
//
// It returns ErrNoTrail for a logger that is nil or disabled, and
// ErrNotAcknowledged for one that is not an AcknowledgedLogger.
func LogAcknowledged(ctx context.Context, logger AuditLogger, event *AuditEvent) error {
	if v := reflect.ValueOf(logger); !v.IsValid() || (v.Kind() == reflect.Pointer && v.IsNil()) || !logger.Enabled() {
		return ErrNoTrail
	}
	acknowledged, ok := logger.(AcknowledgedLogger)
	if !ok {
		return ErrNotAcknowledged
	}
	if event == nil {
		return caerrors.MalformedError("audit: event cannot be nil")
	}

	e := *event
	if e.RequestID == "" {
		e.RequestID = extractRequestID(ctx)
	}
	if e.SourceIP == "" {
		e.SourceIP = extractSourceIP(ctx)
	}
	if e.UserAgent == "" {
		e.UserAgent = extractUserAgent(ctx)
	}
	return acknowledged.LogAcknowledged(ctx, &e)
}

// LogAcknowledged writes event to the log file and syncs that file before it
// returns, and with it the directory when the file is new there. The event does not wait in the buffer, so it can stand in the file
// before events that were logged earlier and are still queued, as an event
// does that Log writes when the buffer is full.
func (l *FileAuditLogger) LogAcknowledged(ctx context.Context, event *AuditEvent) error {
	// Held until the write is done, so that Close cannot close the writer
	// under it (see closeMu).
	l.closeMu.RLock()
	defer l.closeMu.RUnlock()

	if l.closed.Load() {
		return ErrLoggerClosed
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if event == nil {
		return caerrors.MalformedError("audit: event cannot be nil")
	}

	e := *event
	if e.Timestamp.IsZero() {
		e.Timestamp = getCurrentTime()
	}
	if err := e.Validate(); err != nil {
		return caerrors.MalformedError("audit: invalid event: %v", err)
	}

	// Held over the write and the sync: another event's write could rotate
	// the file, and the writer syncs only the file of its last write.
	l.mu.Lock()
	defer l.mu.Unlock()
	if err := l.writeEventLocked(&e); err != nil {
		return err
	}
	return l.syncWriterLocked()
}
