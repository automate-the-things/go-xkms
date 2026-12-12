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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestWireDEKStatus_UsesTheNodeDEKKeyring proves SafetyReport counts the
// embedded qrdb node's tenant DEK keyring: the service's DEK status source is
// the node client's DEK capability.
func TestWireDEKStatus_UsesTheNodeDEKKeyring(t *testing.T) {
	s := newQRDBTestServer(t)
	require.NotNil(t, s.qrdbClient)
	svc := &xkms.XKMSService{}

	s.wireDEKStatus(svc)

	src := svc.DEKStatusSource()
	require.NotNil(t, src)
	assert.Equal(t, s.qrdbClient.DEK(), src)
}

// TestWireDEKStatus_WithoutNodeWiresNone leaves a server with no qrdb node
// reporting no DEKs.
func TestWireDEKStatus_WithoutNodeWiresNone(t *testing.T) {
	s := newMinimalServer(t, &config.Config{})
	svc := &xkms.XKMSService{}

	s.wireDEKStatus(svc)

	assert.Nil(t, svc.DEKStatusSource())
}
