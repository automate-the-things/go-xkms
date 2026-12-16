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

package config

import (
	"encoding/base64"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A policy section without a backend anchor seals to the same bytes as
// before the anchor existed, so a policy the SO sealed earlier still verifies.
func TestDeviceSharePolicyAnchor_AbsentAnchorKeepsTheSeal(t *testing.T) {
	canonical, err := PolicyCanonicalJSON(&PolicySection{MinPINLength: 8})
	require.NoError(t, err)
	assert.NotContains(t, string(canonical), "device_share_policy")
}

func TestDeviceSharePolicyAnchor_Parses(t *testing.T) {
	pub, _ := newBackendKey(t)
	encoded := base64.StdEncoding.EncodeToString(pub)

	key, tenant, ok, err := (&PolicySection{}).DeviceSharePolicyAnchor()
	require.NoError(t, err)
	assert.False(t, ok, "no anchor: no backend policy governs this host")
	assert.Nil(t, key)
	assert.Empty(t, tenant)

	key, tenant, ok, err = (&PolicySection{DeviceSharePolicyKey: encoded, DeviceSharePolicyTenant: "tenant-a"}).DeviceSharePolicyAnchor()
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, pub, key)
	assert.Equal(t, "tenant-a", tenant)

	for name, p := range map[string]PolicySection{
		"key without tenant":    {DeviceSharePolicyKey: encoded},
		"tenant without key":    {DeviceSharePolicyTenant: "tenant-a"},
		"key not base64":        {DeviceSharePolicyKey: "not base64!", DeviceSharePolicyTenant: "tenant-a"},
		"key of the wrong size": {DeviceSharePolicyKey: base64.StdEncoding.EncodeToString(pub[:16]), DeviceSharePolicyTenant: "tenant-a"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, _, err := p.DeviceSharePolicyAnchor()
			require.ErrorIs(t, err, ErrDeviceSharePolicyAnchorInvalid)

			cfg := DefaultConfig()
			cfg.Policy.DeviceSharePolicyKey = p.DeviceSharePolicyKey
			cfg.Policy.DeviceSharePolicyTenant = p.DeviceSharePolicyTenant
			require.ErrorIs(t, cfg.Validate(), ErrConfigInvalid, "a broken anchor fails the config outright")
		})
	}
}

// With an anchor, the host's backend policy is the cached statement the
// backend signed for its tenant; anything else is refused rather than
// read as "no backend policy".
func TestResolveBackendDeviceSharePolicy(t *testing.T) {
	pub, priv := newBackendKey(t)
	anchored := &PolicySection{
		DeviceSharePolicyKey:    base64.StdEncoding.EncodeToString(pub),
		DeviceSharePolicyTenant: "tenant-a",
	}

	t.Run("no anchor", func(t *testing.T) {
		got, err := ResolveBackendDeviceSharePolicy(&PolicySection{}, t.TempDir())
		require.NoError(t, err)
		assert.Nil(t, got)
		got, err = ResolveBackendDeviceSharePolicy(nil, t.TempDir())
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("cached and verified", func(t *testing.T) {
		dir := t.TempDir()
		stmt := backendStatement("tenant-a", time.Now())
		require.NoError(t, SaveDeviceSharePolicyCache(DeviceSharePolicyCachePath(dir), signStatement(t, stmt, priv), pub, "tenant-a"))

		got, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, stmt.Policy, *got)
	})

	t.Run("not cached yet", func(t *testing.T) {
		got, err := ResolveBackendDeviceSharePolicy(anchored, t.TempDir())
		require.ErrorIs(t, err, ErrDeviceSharePolicyUnavailable)
		require.ErrorIs(t, err, ErrDeviceSharePolicyCacheMissing)
		assert.Nil(t, got)
	})

	t.Run("cached for another tenant", func(t *testing.T) {
		dir := t.TempDir()
		other := *anchored
		other.DeviceSharePolicyTenant = "tenant-b"
		require.NoError(t, SaveDeviceSharePolicyCache(DeviceSharePolicyCachePath(dir),
			signStatement(t, backendStatement("tenant-b", time.Now()), priv), pub, "tenant-b"))

		got, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.ErrorIs(t, err, ErrDeviceSharePolicyUnavailable)
		require.ErrorIs(t, err, ErrDeviceSharePolicyCacheInvalid)
		assert.Nil(t, got)
		got, err = ResolveBackendDeviceSharePolicy(&other, dir)
		require.NoError(t, err)
		assert.NotNil(t, got)
	})

	t.Run("cached under another key", func(t *testing.T) {
		dir := t.TempDir()
		otherPub, otherPriv := newBackendKey(t)
		require.NoError(t, SaveDeviceSharePolicyCache(DeviceSharePolicyCachePath(dir),
			signStatement(t, backendStatement("tenant-a", time.Now()), otherPriv), otherPub, "tenant-a"))

		_, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.ErrorIs(t, err, ErrDeviceSharePolicyUnavailable)
		require.ErrorIs(t, err, ErrDeviceSharePolicySignature)
	})

	t.Run("broken anchor", func(t *testing.T) {
		_, err := ResolveBackendDeviceSharePolicy(&PolicySection{DeviceSharePolicyTenant: "tenant-a"}, t.TempDir())
		require.ErrorIs(t, err, ErrDeviceSharePolicyAnchorInvalid)
	})

	t.Run("unreadable cache", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.Mkdir(DeviceSharePolicyCachePath(dir), 0700))
		_, err := ResolveBackendDeviceSharePolicy(anchored, dir)
		require.ErrorIs(t, err, ErrDeviceSharePolicyUnavailable)
	})
}
