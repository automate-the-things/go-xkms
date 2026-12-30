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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var (
	permDeviceShare = auth.ResourceDevice + ":" + auth.ActionShare
	permDeviceSync  = auth.ResourceDevice + ":" + auth.ActionSync
)

// seedDevice pairs tenant's device id straight into reg, past the service.
func seedDevice(t *testing.T, reg *devicereg.Registry, tenant, id string) {
	t.Helper()
	require.NoError(t, reg.Pair(context.Background(), tenant, testDevice(id)))
}

// seedShare shares tenant's device id with subject straight in reg.
func seedShare(t *testing.T, reg *devicereg.Registry, tenant, id, subject string) {
	t.Helper()
	require.NoError(t, reg.Share(context.Background(), tenant, id, devicereg.Share{Subject: subject, SharedAt: time.Now().UTC()}))
}

// sharesOf returns the subjects tenant's device id is shared with.
func sharesOf(t *testing.T, reg *devicereg.Registry, tenant, id string) []string {
	t.Helper()
	device, err := reg.Get(context.Background(), tenant, id)
	require.NoError(t, err)
	out := []string{}
	for _, share := range device.Shares {
		out = append(out, share.Subject)
	}
	return out
}

// TestDeviceShare_RequiresDeviceShare holds that sharing and unsharing need
// device:share: a caller holding every other device permission is denied
// and the record keeps its shares.
func TestDeviceShare_RequiresDeviceShare(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair, permDeviceRevoke, permDeviceSync)
	seedDevice(t, reg, "tenant-1", "phone-1")
	seedShare(t, reg, "tenant-1", "phone-1", "carol")

	requireDenied(t, svc.DeviceShare(ctx, "phone-1", "bob"))
	requireDenied(t, svc.DeviceUnshare(ctx, "phone-1", "carol"))

	assert.Equal(t, []string{"carol"}, sharesOf(t, reg, "tenant-1", "phone-1"))
}

// TestDeviceShare_GrantedSharesInCallerTenant holds that a device:share
// holder shares its own tenant's device, stamped with its subject, and that
// the share never reaches another tenant's device: one of the same ID keeps
// no share, and one only another tenant holds is not found.
func TestDeviceShare_GrantedSharesInCallerTenant(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceShare)
	seedDevice(t, reg, "tenant-1", "phone-1")
	seedDevice(t, reg, "tenant-2", "phone-1")
	seedDevice(t, reg, "tenant-2", "phone-9")

	require.NoError(t, svc.DeviceShare(ctx, "phone-1", "bob"))

	device, err := reg.Get(ctx, "tenant-1", "phone-1")
	require.NoError(t, err)
	require.Len(t, device.Shares, 1)
	assert.Equal(t, "bob", device.Shares[0].Subject)
	assert.Equal(t, "admin", device.Shares[0].SharedBy)
	assert.False(t, device.Shares[0].SharedAt.IsZero())

	assert.Empty(t, sharesOf(t, reg, "tenant-2", "phone-1"), "a share lands in the caller's tenant only")
	assert.ErrorIs(t, svc.DeviceShare(ctx, "phone-9", "bob"), devicereg.ErrDeviceNotFound)
	assert.Empty(t, sharesOf(t, reg, "tenant-2", "phone-9"))
}

// TestDeviceShare_Refusals holds that a granted share of a revoked device or
// to an invalid subject is refused with the registry's error, unwritten.
func TestDeviceShare_Refusals(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceShare)
	seedDevice(t, reg, "tenant-1", "phone-1")
	seedDevice(t, reg, "tenant-1", "phone-2")
	require.NoError(t, reg.Revoke(ctx, "tenant-1", "phone-2", time.Now().UTC()))

	assert.ErrorIs(t, svc.DeviceShare(ctx, "phone-2", "bob"), devicereg.ErrDeviceRevoked)
	assert.ErrorIs(t, svc.DeviceShare(ctx, "phone-1", ""), devicereg.ErrInvalidShare)
	assert.ErrorIs(t, svc.DeviceUnshare(ctx, "phone-1", ""), devicereg.ErrInvalidShare)
	assert.ErrorIs(t, svc.DeviceShare(ctx, "../phone-1", "bob"), devicereg.ErrInvalidID)

	assert.Empty(t, sharesOf(t, reg, "tenant-1", "phone-1"))
	assert.Empty(t, sharesOf(t, reg, "tenant-1", "phone-2"))
}

// TestDeviceUnshare_GrantedUnsharesInCallerTenant holds that a device:share
// holder withdraws a share of its own tenant's device only: another tenant's
// share of the same ID and subject stays.
func TestDeviceUnshare_GrantedUnsharesInCallerTenant(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceShare)
	seedDevice(t, reg, "tenant-1", "phone-1")
	seedDevice(t, reg, "tenant-2", "phone-1")
	seedShare(t, reg, "tenant-1", "phone-1", "bob")
	seedShare(t, reg, "tenant-1", "phone-1", "carol")
	seedShare(t, reg, "tenant-2", "phone-1", "bob")

	require.NoError(t, svc.DeviceUnshare(ctx, "phone-1", "bob"))
	require.NoError(t, svc.DeviceUnshare(ctx, "phone-1", "bob"), "an unshare of a subject with no share succeeds")

	assert.Equal(t, []string{"carol"}, sharesOf(t, reg, "tenant-1", "phone-1"))
	assert.Equal(t, []string{"bob"}, sharesOf(t, reg, "tenant-2", "phone-1"))
}

// TestDeviceSync_RequiresDeviceSync holds that the sync read needs
// device:sync: a caller holding every other device permission is denied and
// handed no record.
func TestDeviceSync_RequiresDeviceSync(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDevicePair, permDeviceRevoke, permDeviceShare)
	seedDevice(t, reg, "tenant-1", "phone-1")

	devices, err := svc.DeviceSync(ctx)
	requireDenied(t, err)
	assert.Nil(t, devices)
}

// TestDeviceSync_ReturnsCallerTenantOnly holds that a device:sync holder
// reads its own tenant's records, active and revoked, with their shares,
// ordered by ID, and none of another tenant's.
func TestDeviceSync_ReturnsCallerTenantOnly(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceSync)
	seedDevice(t, reg, "tenant-1", "phone-2")
	seedDevice(t, reg, "tenant-1", "phone-1")
	seedShare(t, reg, "tenant-1", "phone-2", "bob")
	require.NoError(t, reg.Revoke(ctx, "tenant-1", "phone-2", time.Now().UTC()))
	seedDevice(t, reg, "tenant-2", "phone-9")

	devices, err := svc.DeviceSync(ctx)
	require.NoError(t, err)
	require.Len(t, devices, 2)
	assert.Equal(t, "phone-1", devices[0].ID)
	assert.True(t, devices[0].Active())
	assert.Equal(t, "phone-2", devices[1].ID)
	assert.False(t, devices[1].Active())
	require.Len(t, devices[1].Shares, 1)
	assert.Equal(t, "bob", devices[1].Shares[0].Subject)
}

// TestDeviceShareSync_NoRegistry holds that a granted share, unshare or sync
// with no registry wired is ErrNotConfigured, and that the permission is
// decided first: an ungranted call is denied, not ErrNotConfigured.
func TestDeviceShareSync_NoRegistry(t *testing.T) {
	svc, _, ctx := deviceAuthzService(t, permDeviceShare)
	svc.SetDeviceRegistry(nil)

	assert.ErrorIs(t, svc.DeviceShare(ctx, "phone-1", "bob"), ErrNotConfigured)
	assert.ErrorIs(t, svc.DeviceUnshare(ctx, "phone-1", "bob"), ErrNotConfigured)
	_, err := svc.DeviceSync(ctx)
	requireDenied(t, err)

	syncer, _, syncCtx := deviceAuthzService(t, permDeviceSync)
	syncer.SetDeviceRegistry(nil)
	_, err = syncer.DeviceSync(syncCtx)
	assert.ErrorIs(t, err, ErrNotConfigured)
}

// TestDeviceShareSync_RefusedWithoutEnabledAuthorizer holds that share,
// unshare and sync fail closed: with a registry wired but no Authorizer, or
// one with RBAC disabled, each is denied, with or without an identity on the
// context, and the registry is left as it was.
func TestDeviceShareSync_RefusedWithoutEnabledAuthorizer(t *testing.T) {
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
			seedShare(t, reg, "tenant-1", "phone-1", "carol")
			seedDevice(t, reg, qrdbsdk.SystemTenantID, "phone-1")

			for _, c := range []context.Context{ctx, context.Background()} {
				requireDenied(t, svc.DeviceShare(c, "phone-1", "bob"))
				requireDenied(t, svc.DeviceUnshare(c, "phone-1", "carol"))
				devices, err := svc.DeviceSync(c)
				requireDenied(t, err)
				assert.Nil(t, devices)
			}

			assert.Equal(t, []string{"carol"}, sharesOf(t, reg, "tenant-1", "phone-1"))
			assert.Empty(t, sharesOf(t, reg, qrdbsdk.SystemTenantID, "phone-1"))
		})
	}
}

// TestDeviceShareSync_NoIdentityUnauthenticated holds that with an enabled
// Authorizer a context without an identity is refused, never decided as
// the system tenant.
func TestDeviceShareSync_NoIdentityUnauthenticated(t *testing.T) {
	svc, reg, _ := deviceAuthzService(t, permDevicePair, permDeviceRevoke, permDeviceShare, permDeviceSync)
	seedDevice(t, reg, qrdbsdk.SystemTenantID, "phone-1")
	ctx := context.Background()

	assert.ErrorIs(t, svc.DeviceShare(ctx, "phone-1", "bob"), auth.ErrUnauthenticated)
	assert.ErrorIs(t, svc.DeviceUnshare(ctx, "phone-1", "bob"), auth.ErrUnauthenticated)
	_, err := svc.DeviceSync(ctx)
	assert.ErrorIs(t, err, auth.ErrUnauthenticated)
	assert.Empty(t, sharesOf(t, reg, qrdbsdk.SystemTenantID, "phone-1"))
}
