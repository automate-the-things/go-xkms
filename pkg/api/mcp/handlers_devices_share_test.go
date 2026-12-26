package mcp

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
)

var (
	mcpPermDeviceShare = auth.ResourceDevice + ":" + auth.ActionShare
	mcpPermDeviceSync  = auth.ResourceDevice + ":" + auth.ActionSync
)

// TestDeviceTools_ShareUnshareSync holds that a caller granted device:share
// and device:sync shares its own tenant's device, sees the share in a sync,
// and withdraws it again.
func TestDeviceTools_ShareUnshareSync(t *testing.T) {
	s, reg := newDeviceMCP(t, true, mcpPermDeviceShare, mcpPermDeviceSync)
	ctx := context.Background()
	require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
	require.NoError(t, reg.Pair(ctx, "globex", &devicereg.Device{ID: "tablet-1", IdentityKey: []byte{2}}))

	result, err := s.InvokeMethod(platformScopeMCPCtx("acme"), "device.share", json.RawMessage(`{"id":"phone-1","subject":"bob/laptop"}`))
	require.NoError(t, err)
	assert.Equal(t, &ShareDeviceResult{ID: "phone-1", Subject: "bob/laptop"}, result)
	got, err := reg.Get(ctx, "acme", "phone-1")
	require.NoError(t, err)
	require.Len(t, got.Shares, 1)
	assert.Equal(t, "bob/laptop", got.Shares[0].Subject)
	assert.Equal(t, "admin@acme", got.Shares[0].SharedBy)

	result, err = s.InvokeMethod(platformScopeMCPCtx("acme"), "device.sync", json.RawMessage(`{}`))
	require.NoError(t, err)
	devices := result.(*SyncDevicesResult).Devices
	require.Len(t, devices, 1, "a sync lists the caller's tenant only")
	assert.Equal(t, "phone-1", devices[0].ID)
	require.Len(t, devices[0].Shares, 1)
	assert.Equal(t, "bob/laptop", devices[0].Shares[0].Subject)

	_, err = s.InvokeMethod(platformScopeMCPCtx("acme"), "device.unshare", json.RawMessage(`{"id":"phone-1","subject":"bob/laptop"}`))
	require.NoError(t, err)
	got, err = reg.Get(ctx, "acme", "phone-1")
	require.NoError(t, err)
	assert.Empty(t, got.Shares)

	_, err = s.InvokeMethod(platformScopeMCPCtx("acme"), "device.unshare", json.RawMessage(`{"id":"phone-1","subject":"bob/laptop"}`))
	assert.NoError(t, err, "unsharing a subject the device is not shared with succeeds")
}

// TestDeviceTools_SyncEmptyIsAList holds that a tenant with no device syncs
// to an empty list, not null.
func TestDeviceTools_SyncEmptyIsAList(t *testing.T) {
	s, _ := newDeviceMCP(t, true, mcpPermDeviceSync)
	result, err := s.InvokeMethod(platformScopeMCPCtx("acme"), "device.sync", json.RawMessage(`{}`))
	require.NoError(t, err)
	raw, err := json.Marshal(result)
	require.NoError(t, err)
	assert.JSONEq(t, `{"devices":[]}`, string(raw))
}

// TestDeviceTools_ShareRefusals holds that a missing grant or a missing
// Authorizer is permission denied and changes nothing, another tenant's
// device is not found, and each registry refusal reaches the wire with its
// class's code.
func TestDeviceTools_ShareRefusals(t *testing.T) {
	ctx := context.Background()
	denied := jsonRPCCodeForClass(apierrors.ClassPermissionDenied)
	share := `{"id":"phone-1","subject":"bob"}`

	t.Run("no grant", func(t *testing.T) {
		s, reg := newDeviceMCP(t, true, mcpPermDevicePair, mcpPermDeviceRevoke)
		require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.share", share))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.unshare", share))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.sync", `{}`))
		got, err := reg.Get(ctx, "acme", "phone-1")
		require.NoError(t, err)
		assert.Empty(t, got.Shares, "a refused share records nothing")
	})

	t.Run("share grant does not grant sync", func(t *testing.T) {
		s, _ := newDeviceMCP(t, true, mcpPermDeviceShare)
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.sync", `{}`))
	})

	t.Run("no authorizer", func(t *testing.T) {
		s, reg := newDeviceMCP(t, true)
		s.xkmsService.SetAuthorizer(nil)
		require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.share", share))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.unshare", share))
		assert.Equal(t, denied, deviceCallCode(t, s, "acme", "device.sync", `{}`))
		got, err := reg.Get(ctx, "acme", "phone-1")
		require.NoError(t, err)
		assert.Empty(t, got.Shares, "with no Authorizer a share records nothing")
	})

	t.Run("registry refusals", func(t *testing.T) {
		s, reg := newDeviceMCP(t, true, mcpPermDeviceShare, mcpPermDeviceSync)
		require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-1", IdentityKey: []byte{1}}))
		require.NoError(t, reg.Pair(ctx, "acme", &devicereg.Device{ID: "phone-2", IdentityKey: []byte{2}}))
		require.NoError(t, reg.Revoke(ctx, "acme", "phone-2", time.Now()))
		tests := []struct {
			name, tenant, method, params string
			class                        apierrors.Class
		}{
			{"revoked device", "acme", "device.share", `{"id":"phone-2","subject":"bob"}`, apierrors.ClassFailedPrecondition},
			{"empty subject", "acme", "device.share", `{"id":"phone-1","subject":""}`, apierrors.ClassInvalidArgument},
			{"control character subject", "acme", "device.share", `{"id":"phone-1","subject":"bo\nb"}`, apierrors.ClassInvalidArgument},
			{"unshare empty subject", "acme", "device.unshare", `{"id":"phone-1","subject":""}`, apierrors.ClassInvalidArgument},
			{"invalid id", "acme", "device.share", `{"id":"a/b","subject":"bob"}`, apierrors.ClassInvalidArgument},
			{"unknown device", "acme", "device.share", `{"id":"phone-9","subject":"bob"}`, apierrors.ClassNotFound},
			{"another tenant's device", "globex", "device.share", share, apierrors.ClassNotFound},
			{"another tenant's unshare", "globex", "device.unshare", share, apierrors.ClassNotFound},
		}
		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				assert.Equal(t, jsonRPCCodeForClass(tt.class), deviceCallCode(t, s, tt.tenant, tt.method, tt.params))
			})
		}
		got, err := reg.Get(ctx, "acme", "phone-1")
		require.NoError(t, err)
		assert.Empty(t, got.Shares, "refused shares record nothing")
	})

	t.Run("no registry", func(t *testing.T) {
		s, _ := newDeviceMCP(t, false, mcpPermDeviceShare, mcpPermDeviceSync)
		unavailable := jsonRPCCodeForClass(apierrors.ClassUnavailable)
		assert.Equal(t, unavailable, deviceCallCode(t, s, "acme", "device.share", share))
		assert.Equal(t, unavailable, deviceCallCode(t, s, "acme", "device.unshare", share))
		assert.Equal(t, unavailable, deviceCallCode(t, s, "acme", "device.sync", `{}`))
	})
}
