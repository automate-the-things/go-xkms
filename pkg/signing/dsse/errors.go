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

package dsse

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

var (
	// ErrInvalidEnvelope indicates a DSSE envelope that does not decode, has
	// another payload type than the caller's or carries no signature.
	ErrInvalidEnvelope = errors.New("dsse: invalid envelope")

	// ErrUnsigned indicates an envelope with no signature. It matches
	// ErrInvalidEnvelope.
	ErrUnsigned error = &errs.Detail{Err: ErrInvalidEnvelope, Detail: "no signatures"}

	// ErrInvalidStatement indicates a payload that is not an in-toto
	// statement of an accepted type.
	ErrInvalidStatement = errors.New("dsse: invalid in-toto statement")

	// ErrUnsupportedKey indicates a key that is not RSA, ECDSA on a NIST
	// curve, Ed25519 or ML-DSA, or a public key that is nil or malformed.
	ErrUnsupportedKey = errors.New("dsse: unsupported key type")

	// ErrAlgorithm indicates a signature algorithm that is not named where
	// it must be, that this package does not know, or that the key or its
	// backend does not sign with.
	ErrAlgorithm = errors.New("dsse: signature algorithm refused")

	// ErrSigningFailed indicates a handle that could not sign, or whose
	// signature does not verify under its own public key.
	ErrSigningFailed = errors.New("dsse: signing failed")

	// ErrSignatureInvalid indicates that no envelope signature verifies
	// under the key.
	ErrSignatureInvalid = errors.New("dsse: envelope signature does not verify")
)
