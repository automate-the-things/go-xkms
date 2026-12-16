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
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
)

// SetDeviceRegistry wires the tenant-scoped paired-device registry the
// device verbs act on. Nil leaves them ErrNotConfigured.
func (s *XKMSService) SetDeviceRegistry(reg *devicereg.Registry) { s.devices.store(reg) }

// DeviceRegistry returns the registry SetDeviceRegistry wired, nil when none
// was.
func (s *XKMSService) DeviceRegistry() *devicereg.Registry { return s.devices.load() }

// deviceRegistry decides device:action for the caller in its own tenant
// through the Authorizer (go-qrdb's qrdbsdk.Authorizer behind it), records
// the decision on the audit chain, and only then returns the registry. The
// device family is self-scoped, so the verbs never name another tenant.
func (s *XKMSService) deviceRegistry(ctx context.Context, action string) (*devicereg.Registry, error) {
	if err := s.authorizeAudited(ctx, "", auth.ResourceDevice, action); err != nil {
		return nil, err
	}
	reg := s.devices.load()
	if reg == nil {
		return nil, ErrNotConfigured
	}
	return reg, nil
}

// enforcedDeviceRegistry is deviceRegistry failing closed, for the share,
// unshare and sync verbs (row device-share-policy): with no Authorizer
// wired, or one with RBAC disabled, there is no decision to obtain, so the
// call is refused with a PermissionDeniedError recorded as a denial, never
// allowed as a disabled-RBAC request is elsewhere.
func (s *XKMSService) enforcedDeviceRegistry(ctx context.Context, action string) (*devicereg.Registry, error) {
	if !s.authorizer.Enabled() {
		identity := auth.GetIdentity(ctx)
		denied := &qrdbsdk.PermissionDeniedError{
			Resource: auth.ResourceDevice,
			Action:   action,
			Reason:   "no enabled authorizer decides the device verbs",
		}
		if identity != nil {
			denied.Subject = identity.Subject
		}
		return nil, s.auditDecision(ctx, identity, "", auth.ResourceDevice, action, denied)
	}
	return s.deviceRegistry(ctx, action)
}

// DevicePair records device in the caller's tenant, gated on device:pair.
// The service stamps PairedAt now and PairedBy with the caller's subject; the
// registry refuses a device with no identity key, a revoked one and an ID the
// tenant already holds.
func (s *XKMSService) DevicePair(ctx context.Context, device *devicereg.Device) error {
	reg, err := s.deviceRegistry(ctx, auth.ActionPair)
	if err != nil {
		return err
	}
	if device == nil {
		return ErrNilRequest
	}
	record := *device
	record.PairedAt = time.Now().UTC()
	record.PairedBy = ""
	if identity := auth.GetIdentity(ctx); identity != nil {
		record.PairedBy = identity.Subject
	}
	return reg.Pair(ctx, callerTenant(ctx), &record)
}

// DeviceRevoke revokes the caller's tenant's device id now, gated on
// device:revoke. A device already revoked keeps its first revocation time.
func (s *XKMSService) DeviceRevoke(ctx context.Context, id string) error {
	reg, err := s.deviceRegistry(ctx, auth.ActionRevoke)
	if err != nil {
		return err
	}
	return reg.Revoke(ctx, callerTenant(ctx), id, time.Now().UTC())
}

// DeviceShare grants subject use of the caller's tenant's device id now,
// gated on device:share. The service stamps SharedAt now and SharedBy with
// the caller's subject; the registry refuses an invalid subject and a
// revoked device, and keeps the first share of a subject shared twice.
func (s *XKMSService) DeviceShare(ctx context.Context, id, subject string) error {
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionShare)
	if err != nil {
		return err
	}
	share := devicereg.Share{Subject: subject, SharedAt: time.Now().UTC()}
	if identity := auth.GetIdentity(ctx); identity != nil {
		share.SharedBy = identity.Subject
	}
	return reg.Share(ctx, callerTenant(ctx), id, share)
}

// DeviceUnshare withdraws subject's use of the caller's tenant's device id,
// gated on device:share: the permission that grants a share also withdraws
// it. A subject the device is not shared with is a success.
func (s *XKMSService) DeviceUnshare(ctx context.Context, id, subject string) error {
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionShare)
	if err != nil {
		return err
	}
	return reg.Unshare(ctx, callerTenant(ctx), id, subject)
}

// DeviceSync returns the caller's tenant's device records, active and
// revoked, with their shares, ordered by ID, gated on device:sync: the read
// a host syncs its paired devices from.
func (s *XKMSService) DeviceSync(ctx context.Context) ([]*devicereg.Device, error) {
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionSync)
	if err != nil {
		return nil, err
	}
	return reg.List(ctx, callerTenant(ctx))
}

// PairDevice is DevicePair on the transport wire shape: it pairs req's
// device into the caller's tenant, gated on device:pair. Implements
// transport.DeviceServicer.
func (s *XKMSService) PairDevice(ctx context.Context, req *transport.PairDeviceRequest) (*transport.PairDeviceResponse, error) {
	if req == nil {
		// DevicePair decides device:pair before it refuses the nil device.
		return nil, s.DevicePair(ctx, nil)
	}
	err := s.DevicePair(ctx, &devicereg.Device{
		ID:                         req.ID,
		Name:                       req.Name,
		IdentityKey:                req.IdentityKey,
		AttestationProtocolVersion: req.AttestationProtocolVersion,
	})
	if err != nil {
		return nil, err
	}
	return &transport.PairDeviceResponse{ID: req.ID}, nil
}

// RevokeDevice is DeviceRevoke: it revokes the caller's tenant's device
// deviceID, gated on device:revoke. Implements transport.DeviceServicer.
func (s *XKMSService) RevokeDevice(ctx context.Context, deviceID string) error {
	return s.DeviceRevoke(ctx, deviceID)
}
