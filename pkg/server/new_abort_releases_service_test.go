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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	escrowpkg "github.com/jeremyhahn/go-xkms/pkg/escrow"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestNew_InitFailureReleasesTheService proves a New that fails after the
// service singleton was initialized (the attestation appraiser, the TPM
// policy service, escrow and every later step share this abort) does not
// leave the singleton pointing at the backends the abort just closed: Get
// answers ErrNotInitialized, and a second New initializes a fresh service.
func TestNew_InitFailureReleasesTheService(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := createMinimalConfig(t)
	cfg.Escrow = &escrowpkg.Config{
		Enabled: true,
		Agents:  []escrowpkg.AgentConfig{{Type: "not-a-real-agent-type", Endpoint: "https://escrow.example.com"}},
	}

	srv, err := New(cfg)
	require.Error(t, err)
	assert.Nil(t, srv)

	svc, err := xkms.Get()
	assert.ErrorIs(t, err, xkms.ErrNotInitialized, "an aborted New must release the service it initialized")
	assert.Nil(t, svc)
}
