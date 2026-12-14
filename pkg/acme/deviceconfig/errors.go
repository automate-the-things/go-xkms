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

package deviceconfig

import "errors"

var (
	// ErrTenantRequired is returned when a configuration names no tenant.
	ErrTenantRequired = errors.New("deviceconfig: tenant ID is required")

	// ErrInvalidMAC is returned when the MAC is not a 48-bit hardware address.
	ErrInvalidMAC = errors.New("deviceconfig: invalid MAC address")

	// ErrEKRequired is returned when neither the EK public key nor its digest is set.
	ErrEKRequired = errors.New("deviceconfig: EK public key or EK digest is required")

	// ErrEKAmbiguous is returned when both the EK public key and its digest are set.
	ErrEKAmbiguous = errors.New("deviceconfig: set the EK public key or the EK digest, not both")

	// ErrInvalidEKDigest is returned when the EK digest is not a SHA-256.
	ErrInvalidEKDigest = errors.New("deviceconfig: EK digest must be 32 bytes (SHA-256)")

	// ErrInvalidEKPublicKey is returned when the EK public key is not PKIX DER.
	ErrInvalidEKPublicKey = errors.New("deviceconfig: EK public key is not a PKIX public key")
)
