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

package server

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNewQRDBNode_NilServerContextFallsBackToBackground checks that a Server
// without a context still builds its embedded node.
func TestNewQRDBNode_NilServerContextFallsBackToBackground(t *testing.T) {
	cfg := qrdbBarrierConfig(t)
	s := newMinimalServer(t, cfg)
	s.ctx = nil

	qcfg := s.buildXKMSQRDBConfig()
	qcfg.Protocols.REST = false
	qcfg.Protocols.GRPC = false
	qcfg.Protocols.MCP = false
	qcfg.Protocols.Unix = false

	var err error
	require.NotPanics(t, func() {
		node, nerr := s.newQRDBNode(qcfg, nil, nil)
		err = nerr
		if node != nil {
			t.Cleanup(func() { _ = node.Close() })
		}
	})
	require.NoError(t, err)
}
