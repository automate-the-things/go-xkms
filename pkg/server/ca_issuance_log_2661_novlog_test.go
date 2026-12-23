//go:build !qrdb_vlog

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

	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestInitializeCA_WithoutVlogServiceUsesTheOptOut (#2661): go-qrdb builds
// its verifiable-log service only under the qrdb_vlog tag. A node built
// without it has no log to write to: its CA comes up through the internal,
// warned opt-out, never a configuration setting, and the opt-out is chosen
// only for that reason.
func TestInitializeCA_WithoutVlogServiceUsesTheOptOut(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	s, err := New(reproCA793Config(t, t.TempDir()))
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Shutdown() })
	require.NotNil(t, s.ca)
	require.NotNil(t, s.qrdbNode, "the opt-out is for a node without the log service, not a missing node")

	issuanceLog, unlogged, err := s.caIssuanceLog()
	require.NoError(t, err)
	require.True(t, unlogged, "without the vlog service the CA must take the named opt-out")
	require.Nil(t, issuanceLog)
}
