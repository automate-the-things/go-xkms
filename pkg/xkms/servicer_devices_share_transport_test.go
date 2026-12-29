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

package xkms

import (
	"context"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestShareDevice_TransportShape proves the transport-shaped ShareDevice and
// UnshareDevice reach the gated registry verbs in the caller's tenant and
// keep their refusals.
func TestShareDevice_TransportShape(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceShare)
	seedDevice(t, reg, "tenant-1", "phone-1")
	seedDevice(t, reg, "tenant-2", "phone-1")

	require.NoError(t, svc.ShareDevice(ctx, "phone-1", "bob"))
	require.NoError(t, svc.ShareDevice(ctx, "phone-1", "carol"))
	require.NoError(t, svc.UnshareDevice(ctx, "phone-1", "carol"))
	assert.Equal(t, []string{"bob"}, sharesOf(t, reg, "tenant-1", "phone-1"))
	assert.Empty(t, sharesOf(t, reg, "tenant-2", "phone-1"))
	assert.ErrorIs(t, svc.ShareDevice(ctx, "phone-9", "bob"), devicereg.ErrDeviceNotFound)

	denied, deniedReg, deniedCtx := deviceAuthzService(t, permDeviceSync)
	seedDevice(t, deniedReg, "tenant-1", "phone-1")
	requireDenied(t, denied.ShareDevice(deniedCtx, "phone-1", "bob"))
	requireDenied(t, denied.UnshareDevice(deniedCtx, "phone-1", "bob"))
	assert.Empty(t, sharesOf(t, deniedReg, "tenant-1", "phone-1"))
}

// TestSyncDevices_TransportShape proves SyncDevices returns the caller
// tenant's records with every registry field, revoked and shared ones
// included, an empty non-nil list for a tenant with no devices, and the
// refusal of a caller without device:sync.
func TestSyncDevices_TransportShape(t *testing.T) {
	svc, reg, ctx := deviceAuthzService(t, permDeviceSync)
	empty, err := svc.SyncDevices(ctx)
	require.NoError(t, err)
	require.NotNil(t, empty.Devices)
	assert.Empty(t, empty.Devices)

	seedDevice(t, reg, "tenant-1", "phone-1")
	seedDevice(t, reg, "tenant-1", "phone-2")
	seedShare(t, reg, "tenant-1", "phone-2", "bob")
	require.NoError(t, reg.Revoke(ctx, "tenant-1", "phone-2", time.Now().UTC()))
	seedDevice(t, reg, "tenant-2", "phone-9")

	resp, err := svc.SyncDevices(ctx)
	require.NoError(t, err)
	want := make([]transport.DeviceRecord, 0, 2)
	for _, id := range []string{"phone-1", "phone-2"} {
		d, err := reg.Get(ctx, "tenant-1", id)
		require.NoError(t, err)
		rec := transport.DeviceRecord{
			ID: d.ID, Name: d.Name, IdentityKey: d.IdentityKey,
			AttestationProtocolVersion: d.AttestationProtocolVersion,
			PairedAt:                   d.PairedAt, RevokedAt: d.RevokedAt, PairedBy: d.PairedBy,
		}
		for _, sh := range d.Shares {
			rec.Shares = append(rec.Shares, transport.DeviceShare{Subject: sh.Subject, SharedAt: sh.SharedAt, SharedBy: sh.SharedBy})
		}
		want = append(want, rec)
	}
	assert.Equal(t, want, resp.Devices)
	require.NotNil(t, resp.Devices[1].RevokedAt, "a revoked device keeps its revocation time")
	require.Len(t, resp.Devices[1].Shares, 1)
	assert.Equal(t, "bob", resp.Devices[1].Shares[0].Subject)

	denied, _, deniedCtx := deviceAuthzService(t, permDeviceShare)
	got, err := denied.SyncDevices(deniedCtx)
	requireDenied(t, err)
	assert.Nil(t, got)
}

// TestDeviceShareTransport_RefusedWithoutEnabledAuthorizer proves the
// transport-shaped share, unshare and sync fail closed with no enabled
// Authorizer, as the verbs they call do.
func TestDeviceShareTransport_RefusedWithoutEnabledAuthorizer(t *testing.T) {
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

			for _, c := range []context.Context{ctx, context.Background()} {
				requireDenied(t, svc.ShareDevice(c, "phone-1", "bob"))
				requireDenied(t, svc.UnshareDevice(c, "phone-1", "carol"))
				resp, err := svc.SyncDevices(c)
				requireDenied(t, err)
				assert.Nil(t, resp)
			}
			assert.Equal(t, []string{"carol"}, sharesOf(t, reg, "tenant-1", "phone-1"))
		})
	}
}
