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

package devicereg

import (
	"errors"
	"fmt"
)

var (
	// ErrInvalidConfig reports a registry built without a DAO factory.
	ErrInvalidConfig = errors.New("devicereg: invalid config")

	// ErrInvalidTenant reports an empty or malformed tenant.
	ErrInvalidTenant = errors.New("devicereg: invalid tenant")

	// ErrInvalidID reports a device ID that is not one path-safe name.
	ErrInvalidID = errors.New("devicereg: invalid device ID")

	// ErrInvalidDevice reports a device record that cannot be paired, or a
	// revoke with no time.
	ErrInvalidDevice = errors.New("devicereg: invalid device")

	// ErrDeviceExists reports a pair of an ID the tenant already holds,
	// active or revoked.
	ErrDeviceExists = errors.New("devicereg: device already paired")

	// ErrDeviceNotFound reports an ID the tenant does not hold.
	ErrDeviceNotFound = errors.New("devicereg: device not found")

	// ErrDeviceRevoked reports a share of a revoked device.
	ErrDeviceRevoked = errors.New("devicereg: device revoked")

	// ErrInvalidShare reports a share or unshare whose subject is not one
	// identity (validateSubject), or a share with no time.
	ErrInvalidShare = errors.New("devicereg: invalid share")

	// ErrShareConflict reports a share or unshare whose every
	// compare-and-swap lost to a concurrent write of the same record.
	ErrShareConflict = errors.New("devicereg: share lost every compare-and-swap")

	// ErrInvalidPolicy reports a device-share policy or policy statement
	// that is malformed or does not follow the tenant's current one.
	ErrInvalidPolicy = errors.New("devicereg: invalid device-share policy")

	// ErrPolicyNotFound reports a tenant that has no device-share policy.
	ErrPolicyNotFound = errors.New("devicereg: no device-share policy")

	// ErrPolicyConflict reports a policy write that lost a race to another
	// write of the tenant's policy; it stored nothing.
	ErrPolicyConflict = errors.New("devicereg: device-share policy write lost a race")

	// ErrPolicySignature reports a policy statement whose signature, key,
	// algorithm or tenant does not verify.
	ErrPolicySignature = errors.New("devicereg: device-share policy does not verify")

	// ErrPolicyRollback reports a policy statement whose serial is lower
	// than one the host already accepted.
	ErrPolicyRollback = errors.New("devicereg: device-share policy serial rolled back")

	// ErrPolicyKeyNotProvisioned reports a tenant for which no policy key
	// was provisioned: the registry holds no record naming one.
	ErrPolicyKeyNotProvisioned = errors.New("devicereg: no device-share policy key provisioned")

	// ErrPolicyKeyMismatch reports a policy key that is not the one the
	// tenant's provisioning record names: the recorded key is gone or
	// different, or a key under the policy key's name has no record.
	ErrPolicyKeyMismatch = errors.New("devicereg: device-share policy key is not the provisioned key")

	// ErrRevokeConflict reports a revoke whose every compare-and-swap lost
	// to a concurrent write of the same record.
	ErrRevokeConflict = errors.New("devicereg: revoke lost every compare-and-swap")
)

// StoreError reports a failure of the qrdb store under the registry.
type StoreError struct {
	// Op is the registry operation: pair, get, list, revoke, share or
	// unshare.
	Op string
	// ID is the device ID, empty for a list.
	ID string
	// Err is the store's error.
	Err error
}

// Error implements error.
func (e *StoreError) Error() string {
	return fmt.Sprintf("devicereg: %s %q: %v", e.Op, e.ID, e.Err)
}

// Unwrap returns the store's error.
func (e *StoreError) Unwrap() error { return e.Err }
