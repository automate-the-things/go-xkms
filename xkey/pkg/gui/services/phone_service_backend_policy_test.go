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

package services

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/xkey/pkg/config"
	"github.com/jeremyhahn/go-xkms/xkey/pkg/pairing"
)

// The GUI's pairing decisions take the backend's stricter answer, as the
// CLI's do (#2628): once the policy section names a backend, the allow-list
// keeps only what both devices.yaml and the backend's cached statement allow,
// and nothing pairs until a verified statement is cached.
func TestPhoneService_BackendDeviceSharePolicyCapsThePairingDecisions(t *testing.T) {
	configDir := t.TempDir()
	config.SetConfigDir(configDir)
	t.Cleanup(config.ResetConfigDir)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(config.ConfigPath(), []byte(
		"policy:\n  device_share_policy_key: "+base64.StdEncoding.EncodeToString(pub)+
			"\n  device_share_policy_tenant: tenant-a\n"), 0600))

	digestA, digestB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	userApps := pairing.ApplicationPolicy{AllowedApplications: []pairing.AllowedApplication{
		{PackageName: "com.example.a", SigningDigests: []string{digestA, digestB}},
		{PackageName: "com.example.b", SigningDigests: []string{digestA}},
	}}
	svc := NewPhoneService()
	unattestableAllowed := &phoneConfig{AttestationPolicy: &devicesAttestationPolicy{AllowUnattestableDevices: true}}
	require.True(t, unattestableAllowed.allowsUnattestablePairing())

	resolved, err := svc.ResolvedApplicationPolicy(userApps)
	require.ErrorIs(t, err, config.ErrDeviceSharePolicyUnavailable, "a backend is named and nothing is cached")
	assert.Empty(t, resolved.AllowedApplications)
	assert.False(t, svc.allowUnattestablePairing(unattestableAllowed))

	payload, err := json.Marshal(config.DeviceSharePolicyStatement{
		Tenant:   "tenant-a",
		IssuedAt: time.Now().UTC(),
		Policy: config.DeviceSharePolicy{AllowedApplications: []pairing.AllowedApplication{
			{PackageName: "com.example.a", SigningDigests: []string{digestB}},
		}},
	})
	require.NoError(t, err)
	require.NoError(t, config.SaveDeviceSharePolicyCache(config.DeviceSharePolicyCachePath(configDir),
		config.SignedDeviceSharePolicy{Payload: payload, Signature: ed25519.Sign(priv, payload)}, pub, "tenant-a"))

	resolved, err = svc.ResolvedApplicationPolicy(userApps)
	require.NoError(t, err)
	assert.Equal(t, []pairing.AllowedApplication{{PackageName: "com.example.a", SigningDigests: []string{digestB}}},
		resolved.AllowedApplications, "only the application and digest both allow remain")
	assert.False(t, svc.allowUnattestablePairing(unattestableAllowed),
		"the backend refuses unattestable devices although devices.yaml allows them")
}
