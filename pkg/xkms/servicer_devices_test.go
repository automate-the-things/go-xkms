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

package xkms

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	permDevicePair   = auth.ResourceDevice + ":" + auth.ActionPair
	permDeviceRevoke = auth.ResourceDevice + ":" + auth.ActionRevoke
)

// deviceAuthzService returns a service whose Authorizer grants exactly perms,
// wired to an in-memory device registry, and a context carrying a tenant-1
// identity.
func deviceAuthzService(t *testing.T, perms ...string) (*XKMSService, *devicereg.Registry, context.Context) {
	t.Helper()
	svc, _, _ := setupServiceWithProviders(t)
	grants := map[string]bool{}
	for _, p := range perms {
		grants[p] = true
	}
	svc.SetAuthorizer(auth.NewAuthorizer(&grantSetRBAC{grants: grants}))
	t.Cleanup(func() { svc.SetAuthorizer(nil) })
	reg, err := devicereg.NewRegistry(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetDeviceRegistry(reg)
	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "admin", TenantID: "tenant-1"})
	return svc, reg, ctx
}

func testDevice(id string) *devicereg.Device {
	return &devicereg.Device{ID: id, Name: "phone", IdentityKey: []byte{0x30, 0x01, 0x02}}
}

func requireDenied(t *testing.T, err error) {
	t.Helper()
	var denied *qrdbsdk.PermissionDeniedError
	require.True(t, errors.As(err, &denied), "want a PermissionDeniedError, got %v", err)
}

// TestDevicePair_RequiresDevicePair holds that pairing needs device:pair: a
// caller holding only device:revoke is refused and nothing is recorded.
func TestDevicePair_RequiresDevicePair(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceRevoke)

	requireDenied(t, svc.DevicePair(ctx, testDevice("phone-1")))

	_, err := reg.Get(ctx, "tenant-1", "phone-1")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound)
}

// TestDevicePair_GrantedRecordsInCallerTenant holds that a device:pair holder
// pairs into its own tenant, recorded as paired by the caller.
func TestDevicePair_GrantedRecordsInCallerTenant(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair)

	require.NoError(t, svc.DevicePair(ctx, testDevice("phone-1")))

	got, err := reg.Get(ctx, "tenant-1", "phone-1")
	require.NoError(t, err)
	assert.Equal(t, "admin", got.PairedBy)
	assert.False(t, got.PairedAt.IsZero())
	assert.True(t, got.Active())

	_, err = reg.Get(ctx, "tenant-2", "phone-1")
	assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "a pair lands in the caller's tenant only")
}

// TestDevicePair_NilDevice holds that a granted pair of no device is refused.
func TestDevicePair_NilDevice(t *testing.T) {
	svc, _, ctx := deviceAuthzService(t, permDevicePair)
	assert.ErrorIs(t, svc.DevicePair(ctx, nil), ErrNilRequest)
}

// TestDeviceRevoke_RequiresDeviceRevoke holds that revoking needs
// device:revoke: a device:pair holder is refused and the device stays active.
func TestDeviceRevoke_RequiresDeviceRevoke(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair)
	require.NoError(t, svc.DevicePair(ctx, testDevice("phone-1")))

	requireDenied(t, svc.DeviceRevoke(ctx, "phone-1"))

	active, err := reg.IsActive(ctx, "tenant-1", "phone-1")
	require.NoError(t, err)
	assert.True(t, active)
}

// TestDeviceRevoke_GrantedRevokes holds that a device:revoke holder revokes
// a device of its own tenant.
func TestDeviceRevoke_GrantedRevokes(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair, permDeviceRevoke)
	require.NoError(t, svc.DevicePair(ctx, testDevice("phone-1")))

	require.NoError(t, svc.DeviceRevoke(ctx, "phone-1"))

	active, err := reg.IsActive(ctx, "tenant-1", "phone-1")
	require.NoError(t, err)
	assert.False(t, active)
}

// TestDeviceVerbs_NoRegistry holds that a granted call with no registry wired
// is ErrNotConfigured, and an ungranted one is still refused first.
func TestDeviceVerbs_NoRegistry(t *testing.T) {
	svc, _, ctx := deviceAuthzService(t, permDevicePair)
	svc.SetDeviceRegistry(nil)

	assert.ErrorIs(t, svc.DevicePair(ctx, testDevice("phone-1")), ErrNotConfigured)
	requireDenied(t, svc.DeviceRevoke(ctx, "phone-1"))
}

// TestPairDevice_TransportShape holds that the transport.DeviceServicer pair
// records every field of the request in the caller's tenant and returns its
// ID, and that it decides device:pair before anything else: an ungranted
// caller is refused, even with a nil request.
func TestPairDevice_TransportShape(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair)

	resp, err := svc.PairDevice(ctx, &transport.PairDeviceRequest{
		ID: "phone-1", Name: "Phone", IdentityKey: []byte{0x30, 0x01}, AttestationProtocolVersion: 2,
	})
	require.NoError(t, err)
	assert.Equal(t, "phone-1", resp.ID)
	got, err := reg.Get(ctx, "tenant-1", "phone-1")
	require.NoError(t, err)
	assert.Equal(t, "Phone", got.Name)
	assert.Equal(t, []byte{0x30, 0x01}, got.IdentityKey)
	assert.Equal(t, 2, got.AttestationProtocolVersion)
	assert.Equal(t, "admin", got.PairedBy)

	_, err = svc.PairDevice(ctx, nil)
	assert.ErrorIs(t, err, ErrNilRequest)

	denied, _, deniedCtx := deviceAuthzService(t, permDeviceRevoke)
	_, err = denied.PairDevice(deniedCtx, &transport.PairDeviceRequest{ID: "phone-2", IdentityKey: []byte{0x30}})
	requireDenied(t, err)
	_, err = denied.PairDevice(deniedCtx, nil)
	requireDenied(t, err)
}

// TestRevokeDevice_TransportShape holds that the transport.DeviceServicer
// revoke is gated on device:revoke and revokes the caller's tenant's device.
func TestRevokeDevice_TransportShape(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair, permDeviceRevoke)
	require.NoError(t, svc.DevicePair(ctx, testDevice("phone-1")))

	require.NoError(t, svc.RevokeDevice(ctx, "phone-1"))
	active, err := reg.IsActive(ctx, "tenant-1", "phone-1")
	require.NoError(t, err)
	assert.False(t, active)

	denied, _, deniedCtx := deviceAuthzService(t, permDevicePair)
	requireDenied(t, denied.RevokeDevice(deniedCtx, "phone-1"))
}

// TestDevicePairRevoke_RefusedWithoutEnabledAuthorizer holds that pair and
// revoke fail closed as share, unshare and sync do: with a registry wired but
// no Authorizer, or one with RBAC disabled, each is denied, with or without an
// identity on the context, and the registry is left as it was.
func TestDevicePairRevoke_RefusedWithoutEnabledAuthorizer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		authorizer *auth.Authorizer
	}{
		{"missing", nil},
		{"disabled", auth.NewAuthorizer(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, reg, ctx := deviceAuthzService(t)
			svc.SetAuthorizer(tc.authorizer)
			seedDevice(t, reg, "tenant-1", "phone-1")
			seedDevice(t, reg, qrdbsdk.SystemTenantID, "phone-1")

			for _, c := range []context.Context{ctx, context.Background()} {
				requireDenied(t, svc.DevicePair(c, testDevice("phone-2")))
				requireDenied(t, svc.DeviceRevoke(c, "phone-1"))
				_, err := svc.PairDevice(c, &transport.PairDeviceRequest{ID: "phone-3", IdentityKey: []byte{0x30}})
				requireDenied(t, err)
				requireDenied(t, svc.RevokeDevice(c, "phone-1"))
			}

			for _, tenant := range []string{"tenant-1", qrdbsdk.SystemTenantID} {
				for _, id := range []string{"phone-2", "phone-3"} {
					_, err := reg.Get(ctx, tenant, id)
					assert.ErrorIs(t, err, devicereg.ErrDeviceNotFound, "a refused pair records nothing")
				}
				active, err := reg.IsActive(ctx, tenant, "phone-1")
				require.NoError(t, err)
				assert.True(t, active, "a refused revoke leaves the device active")
			}
		})
	}
}
