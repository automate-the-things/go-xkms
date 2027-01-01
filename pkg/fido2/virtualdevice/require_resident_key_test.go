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
	"testing"

	"github.com/stretchr/testify/require"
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
