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

package gui

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/xkey/pkg/config"
	"github.com/jeremyhahn/go-xkms/xkey/pkg/gui/events"
)

// policyClient is a connected backend that serves its signed device-share
// policy statement.
type policyClient struct {
	transport.Client
	signed config.SignedDeviceSharePolicy
}

func (c *policyClient) FetchDeviceSharePolicy(context.Context) ([]byte, []byte, error) {
	return c.signed.Payload, c.signed.Signature, nil
}

// Connecting to the backend the policy section names caches its signed
// device-share policy for offline use, and the pairing decisions then read
// it (#2628).
func TestApplyConnectionEvent_ConnectRefreshesTheBackendDeviceSharePolicy(t *testing.T) {
	configDir := t.TempDir()
	config.SetConfigDir(configDir)
	t.Cleanup(config.ResetConfigDir)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(config.ConfigPath(), []byte(
		"policy:\n  device_share_policy_key: "+base64.StdEncoding.EncodeToString(pub)+
			"\n  device_share_policy_tenant: tenant-a\n"), 0600))
	unified, err := config.Load()
	require.NoError(t, err)

	a := newConnectionWiringApp()
	a.applyConnectionEvent(events.EventServerConnected, &connectedClient{})
	_, err = config.ResolveBackendDeviceSharePolicy(&unified.Policy, configDir)
	require.ErrorIs(t, err, config.ErrDeviceSharePolicyUnavailable,
		"a backend that serves no policy caches nothing")

	payload, err := json.Marshal(config.DeviceSharePolicyStatement{
		Tenant:   "tenant-a",
		IssuedAt: time.Now().UTC(),
		Policy:   config.DeviceSharePolicy{AllowSecretExport: true},
	})
	require.NoError(t, err)
	a.applyConnectionEvent(events.EventServerConnected, &policyClient{
		signed: config.SignedDeviceSharePolicy{Payload: payload, Signature: ed25519.Sign(priv, payload)},
	})

	require.Eventually(t, func() bool {
		_, err := config.ResolveBackendDeviceSharePolicy(&unified.Policy, configDir)
		return err == nil
	}, 5*time.Second, 10*time.Millisecond, "the connected backend's statement is cached")
	got, err := config.ResolveBackendDeviceSharePolicy(&unified.Policy, configDir)
	require.NoError(t, err)
	assert.True(t, got.AllowSecretExport)
}
