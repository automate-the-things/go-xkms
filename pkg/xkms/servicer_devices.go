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

// enforcedDeviceRegistry is deviceRegistry failing closed, for every device
// verb (row device-share-policy): with no Authorizer wired, or one with RBAC disabled, there is no decision to obtain, so the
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
	if err := requireIdentity(ctx, "device pair"); err != nil {
		return err
	}
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionPair)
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
	tenant, err := callerTenant(ctx, "device pair")
	if err != nil {
		return err
	}
	return reg.Pair(ctx, tenant, &record)
}

// DeviceRevoke revokes the caller's tenant's device id now, gated on
// device:revoke. A device already revoked keeps its first revocation time.
func (s *XKMSService) DeviceRevoke(ctx context.Context, id string) error {
	if err := requireIdentity(ctx, "device revoke"); err != nil {
		return err
	}
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionRevoke)
	if err != nil {
		return err
	}
	tenant, err := callerTenant(ctx, "device revoke")
	if err != nil {
		return err
	}
	return reg.Revoke(ctx, tenant, id, time.Now().UTC())
}

// DeviceShare grants subject use of the caller's tenant's device id now,
// gated on device:share. The service stamps SharedAt now and SharedBy with
// the caller's subject; the registry refuses an invalid subject and a
// revoked device, and keeps the first share of a subject shared twice.
func (s *XKMSService) DeviceShare(ctx context.Context, id, subject string) error {
	if err := requireIdentity(ctx, "device share"); err != nil {
		return err
	}
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionShare)
	if err != nil {
		return err
	}
	share := devicereg.Share{Subject: subject, SharedAt: time.Now().UTC()}
	if identity := auth.GetIdentity(ctx); identity != nil {
		share.SharedBy = identity.Subject
	}
	tenant, err := callerTenant(ctx, "device share")
	if err != nil {
		return err
	}
	return reg.Share(ctx, tenant, id, share)
}

// DeviceUnshare withdraws subject's use of the caller's tenant's device id,
// gated on device:share: the permission that grants a share also withdraws
// it. A subject the device is not shared with is a success.
func (s *XKMSService) DeviceUnshare(ctx context.Context, id, subject string) error {
	if err := requireIdentity(ctx, "device unshare"); err != nil {
		return err
	}
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionShare)
	if err != nil {
		return err
	}
	tenant, err := callerTenant(ctx, "device unshare")
	if err != nil {
		return err
	}
	return reg.Unshare(ctx, tenant, id, subject)
}

// DeviceSync returns the caller's tenant's device records, active and
// revoked, with their shares, ordered by ID, gated on device:sync: the read
// a host syncs its paired devices from.
func (s *XKMSService) DeviceSync(ctx context.Context) ([]*devicereg.Device, error) {
	if err := requireIdentity(ctx, "device sync"); err != nil {
		return nil, err
	}
	reg, err := s.enforcedDeviceRegistry(ctx, auth.ActionSync)
	if err != nil {
		return nil, err
	}
	tenant, err := callerTenant(ctx, "device list")
	if err != nil {
		return nil, err
	}
	return reg.List(ctx, tenant)
}

// PairDevice is DevicePair on the transport wire shape: it pairs req's
// device into the caller's tenant, gated on device:pair. Implements
// transport.DeviceServicer.
func (s *XKMSService) PairDevice(ctx context.Context, req *transport.PairDeviceRequest) (*transport.PairDeviceResponse, error) {
	if err := requireIdentity(ctx, "pair device"); err != nil {
		return nil, err
	}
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
	if err := requireIdentity(ctx, "revoke device"); err != nil {
		return err
	}
	return s.DeviceRevoke(ctx, deviceID)
}

// ShareDevice is DeviceShare: it grants subject use of the caller's tenant's
// device deviceID, gated on device:share. Implements
// transport.DeviceServicer.
func (s *XKMSService) ShareDevice(ctx context.Context, deviceID, subject string) error {
	if err := requireIdentity(ctx, "share device"); err != nil {
		return err
	}
	return s.DeviceShare(ctx, deviceID, subject)
}

// UnshareDevice is DeviceUnshare: it withdraws subject's use of the caller's
// tenant's device deviceID, gated on device:share. Implements
// transport.DeviceServicer.
func (s *XKMSService) UnshareDevice(ctx context.Context, deviceID, subject string) error {
	if err := requireIdentity(ctx, "unshare device"); err != nil {
		return err
	}
	return s.DeviceUnshare(ctx, deviceID, subject)
}

// SyncDevices is DeviceSync on the transport wire shape: the caller's
// tenant's device records with their shares, gated on device:sync, an empty
// list for none. Implements transport.DeviceServicer.
func (s *XKMSService) SyncDevices(ctx context.Context) (*transport.SyncDevicesResponse, error) {
	if err := requireIdentity(ctx, "sync devices"); err != nil {
		return nil, err
	}
	devices, err := s.DeviceSync(ctx)
	if err != nil {
		return nil, err
	}
	resp := &transport.SyncDevicesResponse{Devices: make([]transport.DeviceRecord, 0, len(devices))}
	for _, device := range devices {
		if device == nil {
			continue
		}
		resp.Devices = append(resp.Devices, deviceRecordToTransport(device))
	}
	return resp, nil
}

// deviceRecordToTransport is a registry record on the transport wire shape,
// with copies of its identity key, revocation time and shares.
func deviceRecordToTransport(device *devicereg.Device) transport.DeviceRecord {
	record := transport.DeviceRecord{
		ID:                         device.ID,
		Name:                       device.Name,
		IdentityKey:                append([]byte(nil), device.IdentityKey...),
		AttestationProtocolVersion: device.AttestationProtocolVersion,
		PairedAt:                   device.PairedAt,
		PairedBy:                   device.PairedBy,
	}
	if device.RevokedAt != nil {
		revokedAt := *device.RevokedAt
		record.RevokedAt = &revokedAt
	}
	for _, share := range device.Shares {
		record.Shares = append(record.Shares, transport.DeviceShare{
			Subject:  share.Subject,
			SharedAt: share.SharedAt,
			SharedBy: share.SharedBy,
		})
	}
	return record
}
