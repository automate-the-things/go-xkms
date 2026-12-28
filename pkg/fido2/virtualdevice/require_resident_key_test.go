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

package virtualdevice

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
)

func TestNativeVirtualDevice_RequireResidentKey(t *testing.T) {
	for _, required := range []bool{false, true} {
		device, err := NewNativeVirtualDevice(&NativeVirtualDeviceConfig{
			EnableResidentKey:  true,
			RequireResidentKey: required,
		})
		require.NoError(t, err)
		require.Equal(t, required, device.authenticator.Config().RequireResidentKey)
		require.NoError(t, device.Close())
	}

	_, err := NewNativeVirtualDevice(&NativeVirtualDeviceConfig{RequireResidentKey: true})
	require.ErrorContains(t, err, "require-resident-key")
}

// TestNativeVirtualDevice_RefusalRecorded proves that a device nobody gave a
// logger still records a refused registration, and that a device with one
// records it there. It replaces the process-wide logger, so it must not run in
// parallel.
func TestNativeVirtualDevice_RefusalRecorded(t *testing.T) {
	for _, ownLogger := range []bool{false, true} {
		var defaultLogs, deviceLogs bytes.Buffer
		previous := slog.Default()
		t.Cleanup(func() { slog.SetDefault(previous) })
		slog.SetDefault(slog.New(slog.NewTextHandler(&defaultLogs, nil)))

		config := &NativeVirtualDeviceConfig{EnableResidentKey: true, RequireResidentKey: true}
		want, other := &defaultLogs, &deviceLogs
		if ownLogger {
			config.Logger = slog.New(slog.NewTextHandler(&deviceLogs, nil))
			want, other = other, want
		}
		device, err := NewNativeVirtualDevice(config)
		require.NoError(t, err)

		_, err = device.authenticator.MakeCredential(make([]byte, 32),
			authenticator.RelyingParty{ID: "example.com", Name: "Example"},
			authenticator.User{ID: []byte("user"), Name: "user"},
			[]authenticator.PublicKeyCredentialParam{{Type: "public-key", Alg: authenticator.COSEAlgES256}}, nil)
		require.ErrorIs(t, err, authenticator.ErrOperationDenied)
		require.NoError(t, device.Close())

		require.Contains(t, want.String(), "rp=example.com setting=require-resident-key")
		require.NotContains(t, other.String(), "require-resident-key")
	}
}
