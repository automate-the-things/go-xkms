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

package mcp

import (
	"context"
	"encoding/json"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// mcpDeviceGrants grants exactly its permissions and refuses every other one
// with go-qrdb's typed denial.
type mcpDeviceGrants map[string]bool

func (g mcpDeviceGrants) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	if g[resource+":"+action] {
		return nil
	}
	return &qrdbsdk.PermissionDeniedError{Resource: resource, Action: action}
}

func (mcpDeviceGrants) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (mcpDeviceGrants) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

// newDeviceMCP returns a Server whose service's Authorizer grants exactly
// perms, with an in-memory device registry wired (none when withRegistry is
// false).
func newDeviceMCP(t *testing.T, withRegistry bool, perms ...string) (*Server, *devicereg.Registry) {
	t.Helper()
	server := createTestServer(t)
	grants := mcpDeviceGrants{}
	for _, p := range perms {
		grants[p] = true
	}
	server.xkmsService.SetAuthorizer(auth.NewAuthorizer(grants))
	t.Cleanup(func() { server.xkmsService.SetAuthorizer(nil) })
	var reg *devicereg.Registry
	if withRegistry {
		var err error
		reg, err = devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
		require.NoError(t, err)
	}
	server.xkmsService.SetDeviceRegistry(reg)
	t.Cleanup(func() { server.xkmsService.SetDeviceRegistry(nil) })
	return server, reg
}

var (
	mcpPermDevicePair   = auth.ResourceDevice + ":" + auth.ActionPair
	mcpPermDeviceRevoke = auth.ResourceDevice + ":" + auth.ActionRevoke
)

const mcpPairParams = `{"id":"phone-1","name":"phone","identity_key":"MAEC"}`

func deviceCallCode(t *testing.T, s *Server, tenant, method, params string) int {
	t.Helper()
	_, err := s.InvokeMethod(platformScopeMCPCtx(tenant), method, json.RawMessage(params))
	var keyErr *KeyOpError
	require.ErrorAs(t, err, &keyErr)
	return keyErr.Code
}

// TestDeviceTools_PairRevoke holds that a caller granted device:pair and
// device:revoke pairs a device into its own tenant and revokes it.
func TestDeviceTools_PairRevoke(t *testing.T) {
	s, reg := newDeviceMCP(t, true, mcpPermDevicePair, mcpPermDeviceRevoke)
	ctx := context.Background()

	result, err := s.InvokeMethod(platformScopeMCPCtx("acme"), "device.pair", json.RawMessage(mcpPairParams))
	require.NoError(t, err)
	assert.Equal(t, "phone-1", result.(*DeviceResult).ID)
	got, err := reg.Get(ctx, "acme", "phone-1")
	require.NoError(t, err)
	assert.Equal(t, []byte{0x30, 0x01, 0x02}, got.IdentityKey)
	assert.Equal(t, "admin@acme", got.PairedBy)
	_, err = reg.Get(ctx, "globex", "phone-1")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "the pair lands in the caller's tenant only")

	_, err = s.InvokeMethod(platformScopeMCPCtx("acme"), "device.revoke", json.RawMessage(`{"id":"phone-1"}`))
	require.NoError(t, err)
	active, err := reg.IsActive(ctx, "acme", "phone-1")
	require.NoError(t, err)
	assert.False(t, active)
}

// TestDeviceTools_Refusals holds that a missing grant is permission denied
// (and changes nothing), another tenant's device is not found, and each
// registry refusal reaches the wire with its class's code.
func TestDeviceTools_Refusals(t *testing.T) {
	ctx := context.Background()
	denied := jsonRPCCodeForClass(apierrors.ClassPermissionDenied)

	t.Run("no grant", func(t *testing.T) {
		s, reg := newDeviceMCP(t, true)
		require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-2", IdentityKey: []byte{1}}))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.pair", mcpPairParams))
		_, err := reg.Get(ctx, "acme", "phone-1")
		assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "a refused pair records nothing")
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.revoke", `{"id":"phone-2"}`))
		active, err := reg.IsActive(ctx, "acme", "phone-2")
		require.NoError(t, err)
		assert.True(t, active, "a refused revoke leaves the device active")
	})

	t.Run("registry refusals", func(t *testing.T) {
		s, reg := newDeviceMCP(t, true, mcpPermDevicePair, mcpPermDeviceRevoke)
		require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
		tests := []struct {
			name, tenant, method, params string
			class                        apierrors.Class
		}{
			{"duplicate pair", "acme", "device.pair", mcpPairParams, apierrors.ClassAlreadyExists},
			{"invalid id", "acme", "device.pair", `{"id":"a/b","identity_key":"AQ=="}`, apierrors.ClassInvalidArgument},
			{"no identity key", "acme", "device.pair", `{"id":"phone-3"}`, apierrors.ClassInvalidArgument},
			{"unknown device", "acme", "device.revoke", `{"id":"phone-9"}`, apierrors.ClassNotFound},
			{"another tenant's device", "globex", "device.revoke", `{"id":"phone-1"}`, apierrors.ClassNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				assert.Equal(t, jsonRPCCodeForClass(tt.class), deviceCallCode(t, s, tt.tenant, tt.method, tt.params))
			})
		}
		active, err := reg.IsActive(ctx, "acme", "phone-1")
		require.NoError(t, err)
		assert.True(t, active, "another tenant's revoke leaves the device active")
	})

	t.Run("no registry", func(t *testing.T) {
		s, _ := newDeviceMCP(t, false, mcpPermDevicePair, mcpPermDeviceRevoke)
		unavailable := jsonRPCCodeForClass(apierrors.ClassUnavailable)
		assert.Equal(t, unavailable, deviceCallCode(t, s, "acme", "device.pair", mcpPairParams))
		assert.Equal(t, unavailable, deviceCallCode(t, s, "acme", "device.revoke", `{"id":"phone-1"}`))
	})
}
