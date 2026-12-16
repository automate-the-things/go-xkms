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

package transport

import (
	"fmt"
	"math"
)

// PairDeviceRequest pairs a device into the caller's tenant device registry
// (DeviceServicer.PairDevice), gated on device:pair. The server stamps when
// and by whom the device was paired; the request carries neither.
type PairDeviceRequest struct {
	// ID is the device's name in the tenant: one path-safe name.
	ID string `json:"id"`
	// Name is the human-readable device name.
	Name string `json:"name"`
	// IdentityKey is the device identity public key, SPKI DER (base64 in
	// JSON).
	IdentityKey []byte `json:"identity_key"`
	// AttestationProtocolVersion is the attestation model the device pairs
	// under.
	AttestationProtocolVersion int `json:"attestation_protocol_version,omitempty"`
}

// PairDeviceResponse names the device a pair recorded.
type PairDeviceResponse struct {
	ID string `json:"id"`
}

// ProtocolVersionInt32 returns AttestationProtocolVersion as the int32 the
// gRPC wire carries, refusing a version outside int32's range with
// ErrInvalidRequest rather than truncating it.
func (r *PairDeviceRequest) ProtocolVersionInt32() (int32, error) {
	v := r.AttestationProtocolVersion
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, fmt.Errorf("%w: attestation protocol version %d is out of range", ErrInvalidRequest, v)
	}
	return int32(v), nil
}
