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
