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

import (
	"errors"
	"fmt"
)

var (
	// ErrTenantRequired is returned when a configuration names no tenant.
	ErrTenantRequired = errors.New("deviceconfig: tenant ID is required")

	// ErrTenantAmbiguous is returned when an enrolling device's subject
	// carries more than one OU, so it names no single tenant.
	ErrTenantAmbiguous = errors.New("deviceconfig: subject names more than one tenant (OU)")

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

	// ErrNoConfiguration is returned when the tenant defined no
	// configuration for the device asked for.
	ErrNoConfiguration = errors.New("deviceconfig: no configuration for this device")

	// ErrDuplicateConfiguration is the sentinel a *DuplicateConfigurationError
	// unwraps to.
	ErrDuplicateConfiguration = errors.New("deviceconfig: configuration already defined")

	// ErrTemplateTooLarge is returned by Validate for a template larger
	// than MaxTemplateSize.
	ErrTemplateTooLarge = errors.New("deviceconfig: configuration template exceeds the maximum size")
)

// DuplicateConfigurationError is returned when a tenant already defined a
// configuration for the same MAC and EK.
type DuplicateConfigurationError struct {
	TenantID string
	MAC      string
}

// Error returns the tenant and MAC of the existing configuration.
func (e *DuplicateConfigurationError) Error() string {
	return fmt.Sprintf("%s: tenant %q, MAC %s", ErrDuplicateConfiguration, e.TenantID, e.MAC)
}

// Unwrap returns ErrDuplicateConfiguration.
func (e *DuplicateConfigurationError) Unwrap() error {
	return ErrDuplicateConfiguration
}
