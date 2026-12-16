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

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
)

// PairDeviceParams pairs a device into the caller's tenant registry.
type PairDeviceParams struct {
	// ID is the device's name in the tenant: one path-safe name.
	ID string `json:"id"`
	// Name is the human-readable device name.
	Name string `json:"name"`
	// IdentityKey is the device identity public key, SPKI DER (base64).
	IdentityKey []byte `json:"identity_key"`
	// AttestationProtocolVersion is the attestation model the device pairs
	// under.
	AttestationProtocolVersion int `json:"attestation_protocol_version,omitempty"`
}

// RevokeDeviceParams names the caller's tenant's device to revoke.
type RevokeDeviceParams struct {
	ID string `json:"id"`
}

// DeviceResult names the device a pair recorded or a revoke revoked.
type DeviceResult struct {
	ID string `json:"id"`
}

// ShareDeviceParams names the caller's tenant's device and the subject a
// share grants, or an unshare withdraws, use of it.
type ShareDeviceParams struct {
	ID string `json:"id"`
	// Subject is the identity granted use of the device: 1 to 256 bytes of
	// UTF-8 with no control character.
	Subject string `json:"subject"`
}

// ShareDeviceResult names the device and the subject a share granted or an
// unshare withdrew.
type ShareDeviceResult struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
}

// SyncDevicesParams is device.sync's empty parameter object: the tenant is
// the caller's own.
type SyncDevicesParams struct{}

// SyncDevicesResult carries the caller's tenant's device records, active
// and revoked, with their shares, ordered by ID.
type SyncDevicesResult struct {
	Devices []*devicereg.Device `json:"devices"`
}

// mapDeviceError converts a device verb's error into a *KeyOpError through
// apierrors.DeviceClassOf.
func mapDeviceError(err error, operation string) error {
	return mapClassifiedError(err, operation, apierrors.DeviceClassOf)
}

// handlePairDevice handles device.pair, gated on device:pair. The service
// stamps when and by whom the device was paired.
func (s *Server) handlePairDevice(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "device pair", mapDeviceError, func(ctx context.Context, p *PairDeviceParams) (*DeviceResult, error) {
		err := s.xkmsService.DevicePair(ctx, &devicereg.Device{
			ID:                         p.ID,
			Name:                       p.Name,
			IdentityKey:                p.IdentityKey,
			AttestationProtocolVersion: p.AttestationProtocolVersion,
		})
		if err != nil {
			return nil, err
		}
		return &DeviceResult{ID: p.ID}, nil
	})
}

// handleRevokeDevice handles device.revoke, gated on device:revoke. A device
// already revoked keeps its first revocation time and the call succeeds.
func (s *Server) handleRevokeDevice(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "device revoke", mapDeviceError, func(ctx context.Context, p *RevokeDeviceParams) (*DeviceResult, error) {
		if err := s.xkmsService.DeviceRevoke(ctx, p.ID); err != nil {
			return nil, err
		}
		return &DeviceResult{ID: p.ID}, nil
	})
}

// handleShareDevice handles device.share, gated on device:share. The service
// stamps when and by whom; a revoked device cannot be shared, and a subject
// already shared keeps its first share.
func (s *Server) handleShareDevice(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "device share", mapDeviceError, func(ctx context.Context, p *ShareDeviceParams) (*ShareDeviceResult, error) {
		if err := s.xkmsService.DeviceShare(ctx, p.ID, p.Subject); err != nil {
			return nil, err
		}
		return &ShareDeviceResult{ID: p.ID, Subject: p.Subject}, nil
	})
}

// handleUnshareDevice handles device.unshare, gated on device:share: the
// permission that grants a share also withdraws it. A subject the device is
// not shared with is a success.
func (s *Server) handleUnshareDevice(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "device unshare", mapDeviceError, func(ctx context.Context, p *ShareDeviceParams) (*ShareDeviceResult, error) {
		if err := s.xkmsService.DeviceUnshare(ctx, p.ID, p.Subject); err != nil {
			return nil, err
		}
		return &ShareDeviceResult{ID: p.ID, Subject: p.Subject}, nil
	})
}

// handleSyncDevices handles device.sync, gated on device:sync: the caller's
// tenant's device records with their shares, an empty list for none.
func (s *Server) handleSyncDevices(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "device sync", mapDeviceError, func(ctx context.Context, _ *SyncDevicesParams) (*SyncDevicesResult, error) {
		devices, err := s.xkmsService.DeviceSync(ctx)
		if err != nil {
			return nil, err
		}
		if devices == nil {
			devices = []*devicereg.Device{}
		}
		return &SyncDevicesResult{Devices: devices}, nil
	})
}
