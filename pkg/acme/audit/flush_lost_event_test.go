// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var errSinkRefused = errors.New("sink refused the write")

// refusingSink fails every write while refuse is set, and tells written of
// each write it was asked for.
type refusingSink struct {
	refuse  bool
	written chan struct{}
}

func (w *refusingSink) Write(p []byte) (int, error) {
	defer func() { w.written <- struct{}{} }()
	if w.refuse {
		return 0, errSinkRefused
	}
	return len(p), nil
}

func (*refusingSink) Close() error { return nil }

func lostEvent() *AuditEvent {
	return &AuditEvent{
		Timestamp: time.Now().UTC(),
		EventType: EventCertificateIssued,
		Actor:     "account:test",
		Resource:  "order:test",
		Action:    "issue",
		Result:    ResultSuccess,
	}
}

// TestFlush_ReportsAnEventTheBackgroundWriterLost proves that Flush answers
// for an event that left the buffer, and failed, before Flush was called: Log
// had returned nil for it, so nothing else tells its caller.
func TestFlush_ReportsAnEventTheBackgroundWriterLost(t *testing.T) {
	sink := &refusingSink{refuse: true, written: make(chan struct{}, 16)}
	logger := &FileAuditLogger{
		writer:      sink,
		codec:       DefaultCodec(),
		buffer:      make(chan *AuditEvent, 10),
		flushTicker: time.NewTicker(time.Hour),
		flushChan:   make(chan chan error),
		procDone:    make(chan struct{}),
		enabled:     true,
	}
	logger.wg.Add(1)
	go logger.processEvents()
	t.Cleanup(func() { require.NoError(t, logger.Close()) })

	require.NoError(t, logger.Log(context.Background(), lostEvent()))
	<-sink.written // the background writer has the event, not Flush
	require.ErrorContains(t, logger.Flush(), errSinkRefused.Error())
	require.NoError(t, logger.Flush(), "a lost event is reported once")

	sink.refuse = false
	require.NoError(t, logger.Log(context.Background(), lostEvent()))
	require.NoError(t, logger.Flush(), "a written event is not reported")
}

// TestFlush_ReportsAnEventThePeriodicFlushLost is the same for the ticker.
func TestFlush_ReportsAnEventThePeriodicFlushLost(t *testing.T) {
	logger := &FileAuditLogger{
		writer:   &refusingSink{refuse: true, written: make(chan struct{}, 16)},
		codec:    DefaultCodec(),
		buffer:   make(chan *AuditEvent, 10),
		procDone: make(chan struct{}),
		enabled:  true,
	}
	close(logger.procDone)
	logger.buffer <- lostEvent()
	logger.buffer <- lostEvent()
	logger.drainBuffer()

	err := logger.Flush()
	require.ErrorContains(t, err, errSinkRefused.Error())
	require.ErrorContains(t, err, "2 events")
}
