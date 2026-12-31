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
	"time"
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

// DeviceShare grants one identity of the device's tenant use of a paired
// device (DeviceServicer.ShareDevice).
type DeviceShare struct {
	// Subject is the identity granted use of the device.
	Subject string `json:"subject"`
	// SharedAt is when the share was granted.
	SharedAt time.Time `json:"shared_at"`
	// SharedBy is the principal that granted the share.
	SharedBy string `json:"shared_by,omitempty"`
}

// DeviceRecord is one paired device of the caller's tenant as
// DeviceServicer.SyncDevices returns it: the registry record with its shares.
type DeviceRecord struct {
	// ID is the device's name in the tenant.
	ID string `json:"id"`
	// Name is the human-readable device name.
	Name string `json:"name"`
	// IdentityKey is the device identity public key, SPKI DER (base64 in
	// JSON).
	IdentityKey []byte `json:"identity_key"`
	// AttestationProtocolVersion is the attestation model the device was
	// paired under.
	AttestationProtocolVersion int `json:"attestation_protocol_version,omitempty"`
	// PairedAt is when the device was paired.
	PairedAt time.Time `json:"paired_at"`
	// RevokedAt is when the device was revoked; nil while it is active.
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
	// PairedBy is the principal that paired the device.
	PairedBy string `json:"paired_by,omitempty"`
	// Shares are the identities the tenant granted use of the device,
	// ordered by Subject.
	Shares []DeviceShare `json:"shares,omitempty"`
}

// SyncDevicesResponse carries the caller's tenant's device records, active
// and revoked, with their shares, ordered by ID (DeviceServicer.SyncDevices,
// gated on device:sync).
type SyncDevicesResponse struct {
	Devices []DeviceRecord `json:"devices"`
}

// DeviceSharePolicy is a tenant's device-share policy (SPEC row
// device-policy-document): what a host allows a phone that shares one of the
// tenant's paired devices.
type DeviceSharePolicy struct {
	// AllowUnverifiedPhone allows a phone whose attestation cannot be
	// verified to pair.
	AllowUnverifiedPhone bool `json:"allow_unverified_phone"`
	// Applications are the application identifiers accepted.
	Applications []string `json:"applications"`
	// PinnedDigests are the pinned application signing digests accepted,
	// lowercase hex SHA-256.
	PinnedDigests []string `json:"pinned_digests"`
	// AllowUnpinnedSignatures accepts an application signature whose digest
	// is not pinned.
	AllowUnpinnedSignatures bool `json:"allow_unpinned_signatures"`
	// AllowSecretExport allows a secret to be exported to a phone.
	AllowSecretExport bool `json:"allow_secret_export"`
}

// SetDeviceSharePolicyRequest replaces the caller's tenant's device-share
// policy (gated on device:share).
type SetDeviceSharePolicyRequest struct {
	Policy DeviceSharePolicy `json:"policy"`
}

// SignedDeviceSharePolicy is a tenant's current device-share policy as
// served: Statement is the exact bytes signed, a JSON object of the tenant,
// the serial, the issue time, the algorithm's name and the policy, and
// Signature is the signature over them under the tenant's policy key.
type SignedDeviceSharePolicy struct {
	Statement []byte `json:"statement"`
	Signature []byte `json:"signature"`
}

// DeviceSharePolicyKeyResponse is the public key a host pins to verify the
// caller's tenant's device-share policy.
type DeviceSharePolicyKeyResponse struct {
	// Algorithm is the signature algorithm's crypto-agility name.
	Algorithm string `json:"algorithm"`
	// PublicKey is the public key, SPKI DER.
	PublicKey []byte `json:"public_key"`
}
