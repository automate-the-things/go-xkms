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

package pintpm2

import "strings"

// PlatformAuthProvider abstracts the TPM platform key store's auth operations
// for PIN verification. The pin.TPM2Backend delegates all user PIN verification
// to this provider, which verifies against the PlatformSRK's password auth
// value rather than hierarchy auth.
type PlatformAuthProvider interface {
	// VerifyAuth verifies the user PIN against the PlatformSRK's password auth.
	VerifyAuth(pin string) error

	// ChangeAuth changes the PlatformSRK's password auth (user PIN change).
	ChangeAuth(currentPIN, newPIN string) error

	// GetLockoutInfo returns TPM DA lockout counters:
	// failedAttempts, maxFail, interval, recovery seconds.
	GetLockoutInfo() (failedAttempts, maxFail, interval, recovery int, err error)

	// DictionaryAttackLockoutReset resets the DA lockout counter.
	DictionaryAttackLockoutReset(lockoutAuth []byte) error

	// IsProvisioned returns true if the TPM is provisioned with a PlatformSRK.
	IsProvisioned() bool

	// Provisioned is IsProvisioned with the error that keeps the answer from
	// being known: a read of the SRK's handle that failed for any reason
	// other than an empty handle. The PIN paths use it, so a TPM that cannot
	// be read is reported as that fault and never as a PIN that is not set.
	Provisioned() (bool, error)

	// IsAuthReady returns true when the PlatformSRK's auth value is in a
	// known-good state: it was set by this application or confirmed by a
	// successful verification. IsProvisioned alone is not sufficient — an
	// SRK left by a prior TPM owner is readable but its auth value is
	// unknown, and treating that as a configured user PIN makes the
	// backend claim a PIN it cannot verify.
	IsAuthReady() bool

	// CredentialGeneration returns a counter the provider advances whenever
	// the credential it verifies may have changed: by exactly one on each
	// successful ChangeAuth, and on anything else that may replace the
	// credential (a failed change, a rebind onto another TPM). A backend
	// honours a PIN, and its FIDO2 hash, only at the generation it was
	// confirmed at, so every backend over one provider stops accepting a PIN
	// changed or rebound through any of them.
	CredentialGeneration() uint64
}

// isAuthError returns true if the error indicates a TPM authorization failure.
// Matches raw TPM response codes (TPM_RC_BAD_AUTH, TPM_RC_AUTH_FAIL) via
// their string representations, and the wrapped sentinel error from
// TPM2.VerifyAuth ("auth verification failed"). Since the pin package uses
// the PlatformAuthProvider interface (not go-tpm types directly), this uses
// string matching on the error message as a portable detection mechanism.
func isAuthError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "bad_auth") ||
		strings.Contains(msg, "auth_fail") ||
		strings.Contains(msg, "auth verification failed")
}
