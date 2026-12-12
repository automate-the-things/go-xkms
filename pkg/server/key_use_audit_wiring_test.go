// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package server

import (
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
)

// TestComposedStores_KeyUseAuditIsTheServerSink proves xkmsd's composition
// root hands its audit logger to the key-use audit.
func TestComposedStores_KeyUseAuditIsTheServerSink(t *testing.T) {
	sink := qrdbsdk.NewAuditRingBuffer(8)
	s := &Server{logger: slog.New(slog.DiscardHandler), auditLogger: sink}

	stores := s.composedStores()

	assert.True(t, stores.KeyUseAudit == sink, "key-use audit is not the server's audit logger")
}
