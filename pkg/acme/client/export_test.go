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

package client

import (
	"context"
	"log/slog"
)

// setServeStopHook makes every Serve run of tca call hook once its context
// has ended, before that run is shut down, so a test can hold a cancelled run
// there while a replacement run starts.
func setServeStopHook(tca *TrustedCA, hook func()) {
	setLogHook(tca, serveContextEndedMsg, hook)
}

// setLogHook makes tca call hook, on the goroutine that logs, before each log
// record whose message is msg is handled. It is set before Serve starts.
func setLogHook(tca *TrustedCA, msg string, hook func()) {
	tca.logger = slog.New(&hookHandler{Handler: tca.logger.Handler(), msg: msg, hook: hook})
}

// hookHandler is a slog.Handler that calls hook for one message.
type hookHandler struct {
	slog.Handler
	msg  string
	hook func()
}

// Enabled reports true so that hook runs whatever the wrapped level is.
func (h *hookHandler) Enabled(context.Context, slog.Level) bool { return true }

// Handle calls hook if the record holds the message, then passes it on.
func (h *hookHandler) Handle(ctx context.Context, record slog.Record) error {
	if record.Message == h.msg {
		h.hook()
	}
	if !h.Handler.Enabled(ctx, record.Level) {
		return nil
	}
	return h.Handler.Handle(ctx, record)
}
