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

package server

import (
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// countNodeSealRelease replaces the release of s's node seal with a counter.
func countNodeSealRelease(s *Server) *int {
	released := new(int)
	s.nodeSealClose = func() error {
		*released++
		return nil
	}
	return released
}

// TestCloseQRDBStorage_ReleasesTheNodeSealWithoutANode proves a start that
// resolved the node seal and built no node releases it, once.
func TestCloseQRDBStorage_ReleasesTheNodeSealWithoutANode(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	released := countNodeSealRelease(s)
	for range 2 {
		require.NoError(t, s.closeQRDBStorage())
		require.Equal(t, 1, *released)
	}
}

// unclosableSink is an audit sink whose close fails.
type unclosableSink struct {
	qrdbsdk.NodeAuditLogger
	err error
}

func (u *unclosableSink) Close() error { return errors.Join(u.err, u.NodeAuditLogger.Close()) }

// TestCloseQRDBStorage_ReleasesTheNodeSealAfterAFailedClose proves the node
// seal is released, once, when the audit sink of the node fails to close.
func TestCloseQRDBStorage_ReleasesTheNodeSealAfterAFailedClose(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	s, err := newServerWithCleanup(t, qrdbBarrierConfig(t))
	require.NoError(t, err)
	require.NotNil(t, s.qrdbNode)
	require.NotNil(t, s.qrdbAuditSink)
	sinkErr := errors.New("sink close failed")
	s.qrdbAuditSink = &unclosableSink{NodeAuditLogger: s.qrdbAuditSink, err: sinkErr}
	released := countNodeSealRelease(s)

	err = s.closeQRDBStorage()
	require.ErrorIs(t, err, sinkErr)
	var nodeErr *QRDBNodeError
	require.ErrorAs(t, err, &nodeErr)
	require.Equal(t, 1, *released)
	require.NoError(t, s.closeQRDBStorage())
	require.Equal(t, 1, *released)
}
