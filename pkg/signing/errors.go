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

package signing

import "errors"

var (
	// ErrSignerRequired indicates a nil signer was provided
	ErrSignerRequired = errors.New("signing: signer is required")

	// ErrInvalidSignerOpts indicates invalid signing options
	ErrInvalidSignerOpts = errors.New("signing: invalid signer options")

	// ErrUnsupportedAlgorithm indicates the signing algorithm is not supported
	ErrUnsupportedAlgorithm = errors.New("signing: unsupported signing algorithm")

	// ErrInvalidHashFunction indicates an invalid or unavailable hash function
	ErrInvalidHashFunction = errors.New("signing: invalid or unavailable hash function")

	// ErrSigningFailed indicates the signing operation failed
	ErrSigningFailed = errors.New("signing: operation failed")

	// ErrPublicKeyRequired indicates a nil public key was given to Verify
	ErrPublicKeyRequired = errors.New("signing: public key is required")

	// ErrSignatureRequired indicates an empty signature was given to Verify
	ErrSignatureRequired = errors.New("signing: signature is required")

	// ErrUnsupportedKeyType indicates Verify was given a key that is
	// neither RSA nor ML-DSA
	ErrUnsupportedKeyType = errors.New("signing: unsupported key type, RSA or ML-DSA required")

	// ErrVerificationFailed indicates the signature does not verify
	ErrVerificationFailed = errors.New("signing: signature verification failed")

	// ErrKeyVersionListerRequired indicates KeySet was given no way to list
	// the key's versions
	ErrKeyVersionListerRequired = errors.New("signing: key version lister is required")

	// ErrKeyIDRequired indicates KeySet was given no key name
	ErrKeyIDRequired = errors.New("signing: key identifier is required")

	// ErrBackendRequired indicates KeySet was given no backend name
	ErrBackendRequired = errors.New("signing: key backend is required")

	// ErrKeyStatusMissing indicates a key version listing that does not
	// report the key's own status, so a revoked key cannot be told apart
	ErrKeyStatusMissing = errors.New("signing: key version listing has no key status")

	// ErrPublicKeyMissing indicates an enabled key version has no public key
	ErrPublicKeyMissing = errors.New("signing: enabled key version has no public key")

	// ErrPublicKeyUnreadable indicates an enabled key version's public key
	// does not parse
	ErrPublicKeyUnreadable = errors.New("signing: key version public key cannot be read")

	// ErrKeyAlgorithmUnsupported indicates a key whose public key maps to no
	// JOSE signature algorithm
	ErrKeyAlgorithmUnsupported = errors.New("signing: key algorithm has no JOSE name")

	// ErrSignatureSchemeMismatch indicates a key version whose recorded
	// signature scheme does not fit its public key, such as an RSA scheme on
	// an elliptic-curve key
	ErrSignatureSchemeMismatch = errors.New("signing: key version signature scheme does not fit its public key")

	// ErrHybridKeyPair indicates a hybrid signer or public key that is not one
	// RSA, ECDSA or Ed25519 key and one ML-DSA key, in that order
	ErrHybridKeyPair = errors.New("signing: a hybrid key pair is one classical and one ML-DSA key")

	// ErrHybridSignatureMalformed indicates a hybrid signature that is not two
	// non-empty length-prefixed signatures and nothing else
	ErrHybridSignatureMalformed = errors.New("signing: malformed hybrid signature")
)
