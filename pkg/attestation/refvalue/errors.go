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

package refvalue

import "errors"

// Sentinel errors. Every error this package returns either is one of these or
// wraps one (through pkg/errs), so callers match with errors.Is.
var (
	// ErrTrustSource reports VerifyOptions that name no trust source, or
	// both: exactly one of PublicKey and Roots must be set.
	ErrTrustSource = errors.New("refvalue: exactly one of PublicKey and Roots must be set")

	// ErrMalformed reports input that is not a well-formed signed CoRIM: not
	// a COSE_Sign1 message, a missing or wrong content type, missing
	// corim-meta, or an unsigned CoRIM that fails validation.
	ErrMalformed = errors.New("refvalue: not a well-formed signed CoRIM")

	// ErrCoSWIDTagVersion reports an embedded CoSWID tag without the
	// tag-version field (key 12) RFC 9393 requires; it is joined with
	// ErrMalformed.
	ErrCoSWIDTagVersion = errors.New("refvalue: coswid: tag-version is required")

	// ErrSignerChain reports a COSE x5chain header that is absent, does not
	// parse, or does not chain to the configured roots.
	ErrSignerChain = errors.New("refvalue: signer certificate chain is not trusted")

	// ErrSignature reports a COSE_Sign1 signature that does not verify under
	// the trusted signer key.
	ErrSignature = errors.New("refvalue: signed CoRIM signature does not verify")

	// ErrNotYetValid reports a CoRIM whose signature or RIM validity period
	// starts after the verification time.
	ErrNotYetValid = errors.New("refvalue: signed CoRIM is not yet valid")

	// ErrExpired reports a CoRIM whose signature or RIM validity period ended
	// before the verification time.
	ErrExpired = errors.New("refvalue: signed CoRIM has expired")

	// ErrPCRIndex reports a uint measurement key that cannot name a PCR.
	ErrPCRIndex = errors.New("refvalue: measurement key is not a PCR index (0-23)")

	// ErrRegisterName reports a register name that is not one of
	// Registers.
	ErrRegisterName = errors.New("refvalue: not a named register")

	// ErrDigestLength reports a digest whose length does not match its
	// declared hash algorithm.
	ErrDigestLength = errors.New("refvalue: digest length does not match its algorithm")

	// ErrUnsupportedHash reports a hash PCRDigests cannot select.
	ErrUnsupportedHash = errors.New("refvalue: hash is not one of SHA-256, SHA-384, SHA-512")

	// ErrComponentDigest is returned when a component measurement does not
	// carry exactly one digest of the requested hash.
	ErrComponentDigest = errors.New("refvalue: component measurement needs exactly one digest of the requested hash")

	// ErrComponentOrdinal is returned when a component's class index is too
	// large to name an event.
	ErrComponentOrdinal = errors.New("refvalue: component class index is out of range")

	// ErrComponentKey is returned when a component measurement's key is
	// neither a register (uint) nor absent: a component names a boot event
	// by its register, or a stage only the hardware root vouches for by none.
	ErrComponentKey = errors.New("refvalue: component measurement key is neither a register nor absent")

	// ErrComponentDuplicate is returned when two components name the same
	// event: the same register and the same position.
	ErrComponentDuplicate = errors.New("refvalue: two components name the same event")
)
