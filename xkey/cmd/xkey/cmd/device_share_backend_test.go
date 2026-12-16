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

package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	xkeyconfig "github.com/jeremyhahn/go-xkms/xkey/pkg/config"
)

// The CLI's backend device-share policy is the statement cached in the
// config directory under the policy section's anchor: with it, device pair,
// listen and relay take the backend's stricter answer; without a cache they
// refuse (#2628).
func TestBackendDeviceSharePolicy_ReadsTheAnchoredCache(t *testing.T) {
	configDir := t.TempDir()
	xkeyconfig.SetConfigDir(configDir)
	t.Cleanup(xkeyconfig.ResetConfigDir)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	unified := xkeyconfig.DefaultConfig()

	got, err := backendDeviceSharePolicy(unified)
	require.NoError(t, err)
	require.Nil(t, got, "no anchor: no backend policy")
	got, err = backendDeviceSharePolicy(nil)
	require.NoError(t, err)
	require.Nil(t, got)

	unified.Policy.DeviceSharePolicyKey = base64.StdEncoding.EncodeToString(pub)
	unified.Policy.DeviceSharePolicyTenant = "tenant-a"
	_, err = backendDeviceSharePolicy(unified)
	require.ErrorIs(t, err, xkeyconfig.ErrDeviceSharePolicyUnavailable, "anchored but nothing cached: refuse")

	payload, err := json.Marshal(xkeyconfig.DeviceSharePolicyStatement{
		Tenant:   "tenant-a",
		IssuedAt: time.Now().UTC(),
		Policy:   xkeyconfig.DeviceSharePolicy{AllowSecretExport: true},
	})
	require.NoError(t, err)
	require.NoError(t, xkeyconfig.SaveDeviceSharePolicyCache(xkeyconfig.DeviceSharePolicyCachePath(configDir),
		xkeyconfig.SignedDeviceSharePolicy{Payload: payload, Signature: ed25519.Sign(priv, payload)}, pub, "tenant-a"))

	got, err = backendDeviceSharePolicy(unified)
	require.NoError(t, err)
	require.NotNil(t, got)
	require.True(t, allowPhoneSyncExport(true, nil, got), "the backend allows export and --allow-sync asks for it")
	require.False(t, allowUnattestablePairing(&DevicesConfig{AttestationPolicy: &AttestationPolicy{AllowUnattestableDevices: true}}, nil, got),
		"the backend refuses unattestable pairing although devices.yaml allows it")
}
