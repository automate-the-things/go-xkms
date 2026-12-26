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

//go:build !usb

package usb

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
)

// TestConnect_NoUSBSupportKeepsItsCause checks a caller can tell a binary built
// without USB support from a phone that is not there.
func TestConnect_NoUSBSupportKeepsItsCause(t *testing.T) {
	key, ok := requireStaticKey(t)
	if !ok {
		return
	}
	tr, err := New()
	require.NoError(t, err)
	tr.WithNoiseConfig(&NoiseConfig{LocalStaticPrivateKey: privateKeyBytes(t, key)})

	err = tr.Connect(context.Background())
	require.ErrorIs(t, err, transport.ErrConnectionFailed)
	assert.ErrorIs(t, err, pairingproto.ErrUSBUnavailable)
}
