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
