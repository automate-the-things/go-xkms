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

//go:build gcpkms

package gcpkms

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

var (
	// ErrNotInitialized is returned when the KMS client is not initialized.
	ErrNotInitialized = errors.New("gcpkms: client not initialized")

	// ErrInvalidConfig is returned when the configuration is invalid.
	ErrInvalidConfig = errors.New("gcpkms: invalid configuration")

	// ErrKeyNotFound is returned when the specified key cannot be found. It
	// is an alias of backend.ErrKeyNotFound so
	// errors.Is(err, backend.ErrKeyNotFound) recognizes it without any
	// wrapping, matching every other backend.
	ErrKeyNotFound = backend.ErrKeyNotFound

	// ErrKeyRetrievalFailed is returned when GetCryptoKey (or the local
	// metadata lookup that precedes it) fails for a reason other than the
	// key genuinely not existing -- a gRPC transport fault, throttling, or
	// an IAM/authorization denial. It must not satisfy
	// errors.Is(err, backend.ErrKeyNotFound): callers use that distinction
	// to decide whether generating a replacement key is safe.
	ErrKeyRetrievalFailed = errors.New("gcpkms: key retrieval failed")

	// ErrAdoptedKeyMismatch is returned by AdoptKey when the Cloud KMS key
	// of that name is not the key asked for: another purpose or another
	// algorithm. No record is written for it.
	ErrAdoptedKeyMismatch = errors.New("gcpkms: the Cloud KMS key of that name is not the key asked for")

	// ErrUnsupportedKeyType is returned when an unsupported key type is requested.
	ErrUnsupportedKeyType = errors.New("gcpkms: unsupported key type")

	// ErrUnsupportedOperation is returned when an operation is not supported.
	ErrUnsupportedOperation = errors.New("gcpkms: unsupported operation")

	// ErrInvalidProjectID is returned when the project ID is invalid or empty.
	ErrInvalidProjectID = errors.New("gcpkms: invalid project ID")

	// ErrInvalidLocationID is returned when the location ID is invalid or empty.
	ErrInvalidLocationID = errors.New("gcpkms: invalid location ID")

	// ErrInvalidKeyRingID is returned when the key ring ID is invalid or empty.
	ErrInvalidKeyRingID = errors.New("gcpkms: invalid key ring ID")

	// ErrInvalidCredentials is returned when credentials are invalid or cannot be loaded.
	ErrInvalidCredentials = errors.New("gcpkms: invalid credentials")

	// ErrKeyAlreadyExists is returned when attempting to create a key that
	// already exists. It is an alias of backend.ErrKeyAlreadyExists so a
	// get-or-generate caller recognizes a lost generate race with
	// errors.Is(err, backend.ErrKeyAlreadyExists), matching every other
	// backend (go-xkms#1599).
	ErrKeyAlreadyExists = backend.ErrKeyAlreadyExists

	// ErrInvalidKeyAttributes is returned when key attributes are invalid.
	ErrInvalidKeyAttributes = errors.New("gcpkms: invalid key attributes")

	// ErrUnsupportedKeySize is returned when an unsupported RSA key size is requested.
	ErrUnsupportedKeySize = errors.New("gcpkms: unsupported key size")

	// ErrUnsupportedCurve is returned when an unsupported elliptic curve is requested.
	ErrUnsupportedCurve = errors.New("gcpkms: unsupported elliptic curve")

	// ErrInvalidSignature is returned when signature verification fails.
	ErrInvalidSignature = errors.New("gcpkms: invalid signature")

	// ErrInvalidDigest is returned when the digest is invalid or has an incorrect length.
	ErrInvalidDigest = errors.New("gcpkms: invalid digest")

	// ErrNoPrimaryVersion is returned when an ENCRYPT_DECRYPT crypto key has
	// no primary version, so no key version can be resolved for encryption.
	ErrNoPrimaryVersion = errors.New("gcpkms: crypto key has no primary version")

	// ErrNoUsableVersion is returned when an asymmetric crypto key has no
	// enabled or pending version, so no key version can be resolved for
	// signing, decryption, or public key retrieval.
	ErrNoUsableVersion = errors.New("gcpkms: crypto key has no enabled version")

	// ErrInvalidVersionName is returned when Cloud KMS reports a crypto key
	// version whose name does not end in a numeric version ID.
	ErrInvalidVersionName = errors.New("gcpkms: invalid crypto key version name")

	// ErrKeyTenantMismatch is returned when a caller gets, signs with,
	// rotates, imports into or deletes a key whose CryptoKey owner label names
	// another tenant, or a key that carries no go-xkms labels, which is
	// refused for every caller (go-xkms#3292, go-xkms#3322). It does not satisfy
	// errors.Is(err, backend.ErrKeyNotFound): a get-or-create caller must
	// not go on to create a key of a name another tenant holds.
	ErrKeyTenantMismatch = errors.New("gcpkms: key belongs to another tenant")

	// ErrKeyNotAdopted is returned when an object of the name exists but
	// carries no go-xkms owner (backend.ErrKeyNotAdopted). The error also
	// satisfies errors.Is(err, ErrKeyTenantMismatch): the object is not the
	// caller's until a system administrator adopts it with AdoptKey.
	ErrKeyNotAdopted = backend.ErrKeyNotAdopted
)
