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

package usb

import (
	"context"
	"testing"

	"github.com/jeremyhahn/go-truststrap/pkg/noiseproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
)

// TestConnect_FailureKeepsItsCause checks a caller can tell why each step of
// Connect failed: the error matches the step's sentinel and the cause under it.
func TestConnect_FailureKeepsItsCause(t *testing.T) {
	key, ok := requireStaticKey(t)
	if !ok {
		return
	}
	private := privateKeyBytes(t, key)
	otherFingerprint := make([]byte, 32)
	otherFingerprint[0] = 0xff

	tests := []struct {
		name     string
		phone    *fakePhone
		noise    *NoiseConfig
		prepare  func(*Transport)
		sentinel error
		cause    error
	}{
		{
			name:     "the configured key does not load",
			phone:    &fakePhone{},
			noise:    &NoiseConfig{LocalStaticPrivateKey: []byte("short")},
			sentinel: ErrNoiseNotConfigured,
			cause:    bootstrap.ErrNoiseInvalidMessage,
		},
		{
			name:     "the configured key cannot be copied",
			phone:    &fakePhone{},
			noise:    &NoiseConfig{LocalStaticPrivateKey: private},
			prepare:  func(tr *Transport) { tr.noise.localKey.Destroy() },
			sentinel: ErrNoiseNotConfigured,
			cause:    noiseproto.ErrProtectedMemory,
		},
		{
			name:     "the context ends while the bus connects",
			phone:    &fakePhone{connectErr: context.Canceled},
			noise:    &NoiseConfig{LocalStaticPrivateKey: private},
			sentinel: transport.ErrConnectionFailed,
			cause:    context.Canceled,
		},
		{
			name:     "the handshake refuses the remote key",
			phone:    &fakePhone{},
			noise:    &NoiseConfig{LocalStaticPrivateKey: private, ExpectedRemoteStatic: []byte("short")},
			sentinel: transport.ErrConnectionFailed,
			cause:    bootstrap.ErrNoiseHandshakeFailed,
		},
		{
			name:     "the handshake meets another device",
			phone:    &fakePhone{fingerprint: make([]byte, 32)},
			noise:    &NoiseConfig{LocalStaticPrivateKey: private, ExpectedDeviceFingerprint: otherFingerprint},
			sentinel: transport.ErrConnectionFailed,
			cause:    pairingproto.ErrUntrustedDevice,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tr, err := New()
			require.NoError(t, err)
			tr.phoneUSB = tt.phone
			tr.WithNoiseConfig(tt.noise)
			if tt.prepare != nil {
				tt.prepare(tr)
			}

			err = tr.Connect(context.Background())
			require.ErrorIs(t, err, tt.sentinel)
			assert.ErrorIs(t, err, tt.cause)
			assert.False(t, tr.connected)
		})
	}
}
