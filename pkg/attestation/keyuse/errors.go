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

package keyuse

import "errors"

// ErrNoTrustRoots reports a Verifier asked for without a trust-root store.
var ErrNoTrustRoots = errors.New("keyuse: no trust-root store")

// Every refusal of Verify wraps exactly one of these sentinels, except that
// of a context that is done, which is the context's own error.
var (
	// ErrUnknownFormat reports evidence whose Format Verify does not read.
	ErrUnknownFormat = errors.New("keyuse: unknown evidence format")

	// ErrStatement reports a statement or a chain that cannot be read, a
	// certificate that is not a PIV attestation, or a registration whose
	// attestation does not verify.
	ErrStatement = errors.New("keyuse: statement is malformed or does not verify")

	// ErrNoMaker reports a registration without a maker's signature over
	// what the authenticator says: self-attestation, attestation "none", or
	// a format other than "packed".
	ErrNoMaker = errors.New("keyuse: registration is not signed by an authenticator's maker")

	// ErrUntrustedMaker reports a statement whose signer has no path to an
	// authenticator-maker root of the trust-root store, or a store that
	// cannot be read.
	ErrUntrustedMaker = errors.New("keyuse: signer does not reach an authenticator-maker root")

	// ErrOtherKey reports evidence for another key, credential or relying
	// party than the enrolled one.
	ErrOtherKey = errors.New("keyuse: evidence is not for the enrolled key")
)
