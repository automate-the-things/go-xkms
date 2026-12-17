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

package tpm2

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

var (
	// ErrNotInitialized indicates the TPM2 backend has not been initialized
	ErrNotInitialized = errors.New("tpm2: backend not initialized")

	// ErrAlreadyInitialized indicates the TPM2 backend is already initialized
	ErrAlreadyInitialized = errors.New("tpm2: backend already initialized")

	// ErrInvalidConfig indicates the configuration is invalid
	ErrInvalidConfig = errors.New("tpm2: invalid configuration")

	// ErrKeyNotFound indicates the requested key was not found. It is an
	// alias of backend.ErrKeyNotFound (rather than a distinct sentinel) so
	// errors.Is(err, backend.ErrKeyNotFound) recognizes it without any
	// wrapping, keeping this backend's not-found signal identical to every
	// other backend's.
	ErrKeyNotFound = backend.ErrKeyNotFound

	// ErrKeyRetrievalFailed indicates GetKey could not determine whether the
	// requested key exists because the underlying key store (file, TPM
	// context, etc.) returned an error other than "not found" -- a
	// transient I/O failure, permission error, or corrupt blob. Callers
	// must not treat this as ErrKeyNotFound: doing so risks silently
	// generating a replacement for a key the backend merely failed to read.
	ErrKeyRetrievalFailed = errors.New("tpm2: key retrieval failed")

	// ErrUnsupportedKeyAlgorithm indicates the key algorithm is not supported
	ErrUnsupportedKeyAlgorithm = errors.New("tpm2: unsupported key algorithm")

	// ErrUnsupportedOperation indicates the operation is not supported
	ErrUnsupportedOperation = errors.New("tpm2: operation not supported")

	// ErrKeyRotationNotSupported indicates key rotation is not supported for TPM2 keys
	ErrKeyRotationNotSupported = errors.New("tpm2: key rotation not supported for hardware-backed keys")

	// ErrDecryptionNotSupported indicates decryption is not supported for this key type
	ErrDecryptionNotSupported = errors.New("tpm2: decryption not supported for this key type")

	// ErrInvalidKeyAttributes indicates the key attributes are invalid
	ErrInvalidKeyAttributes = errors.New("tpm2: invalid key attributes")

	// ErrInvalidKDFParams indicates the key derivation parameters supplied
	// for an ECDH derivation are missing or unusable
	ErrInvalidKDFParams = errors.New("tpm2: invalid KDF parameters")

	// ErrTPMNotAvailable indicates the TPM device is not available
	ErrTPMNotAvailable = errors.New("tpm2: TPM device not available")

	// ErrSessionCreationFailed indicates a TPM session could not be created
	ErrSessionCreationFailed = errors.New("tpm2: failed to create session")

	// ErrAttestationFailed indicates that TPM2_Certify or attestation processing failed
	ErrAttestationFailed = errors.New("tpm2: attestation failed")

	// ErrIAKNotProvisioned indicates the IAK is not provisioned on the TPM
	ErrIAKNotProvisioned = errors.New("tpm2: IAK not provisioned")

	// ErrAuthVerifyFailed indicates that auth verification failed on the SRK
	ErrAuthVerifyFailed = errors.New("tpm2: auth verification failed")

	// ErrAuthProbeFailed indicates that the SRK auth probe failed for a reason
	// OTHER than a wrong PIN (e.g. a malformed probe surfacing as
	// TPM_RC_ATTRIBUTES, a missing handle, or a transport fault). It must not be
	// treated as an invalid-PIN signal.
	ErrAuthProbeFailed = errors.New("tpm2: auth probe failed (not an auth failure)")

	// ErrAuthChangeFailed indicates that changing the auth value failed
	ErrAuthChangeFailed = errors.New("tpm2: auth change failed")

	// ErrLockoutQueryFailed indicates that querying the DA lockout status failed
	ErrLockoutQueryFailed = errors.New("tpm2: lockout status query failed")

	// ErrLockoutResetFailed indicates that resetting the DA lockout counter failed
	ErrLockoutResetFailed = errors.New("tpm2: lockout reset failed")

	// ErrNilSealedData indicates that nil sealed data was provided to Unseal
	ErrNilSealedData = errors.New("tpm2: sealed data is required")

	// ErrKeysRequired indicates Config.Keys was left unset. There is no
	// default key store: this package never opens one of its own. Callers
	// must supply Keys explicitly -- e.g. pkg/server's tpm2 DAO factory, or
	// an SDK/library caller's datastore handle.
	ErrKeysRequired = errors.New("tpm2: key store is required")

	// ErrPersistentHandleOccupied indicates GenerateKey was asked to keep a
	// key at a persistent handle that already holds an object. The existing
	// object is never evicted or overwritten.
	ErrPersistentHandleOccupied = errors.New("tpm2: persistent handle already occupied")

	// ErrPersistentKeyMismatch indicates the object at a persistent handle is
	// not a signing key of the algorithm and size the key attributes name.
	ErrPersistentKeyMismatch = errors.New("tpm2: persistent handle holds a different key")

	// ErrPersistentHandleTenant indicates a tenant-scoped key asked for a
	// persistent handle. Persistent handles are a TPM-wide namespace, so only
	// system keys may use them.
	ErrPersistentHandleTenant = errors.New("tpm2: persistent handles are reserved for system keys")

	// ErrPersistentKeyOwnership indicates a delete of a key at a persistent
	// handle that has no record of the handle and the TPM Name of the object
	// put there: what the handle holds cannot be shown to be that key, so
	// it is never evicted.
	ErrPersistentKeyOwnership = errors.New("tpm2: persistent key ownership cannot be established")

	// ErrPersistentRecordCorrupt indicates a persistent handle record that
	// cannot be decoded.
	ErrPersistentRecordCorrupt = errors.New("tpm2: persistent handle record is corrupt")

	// ErrPersistentKeyUsage indicates GenerateKey was asked to keep at a
	// persistent handle a key that is not an unrestricted signing key (an
	// encryption, encapsulation or attestation key): lookup and deletion of
	// a persistent key accept only an unrestricted signing key.
	ErrPersistentKeyUsage = errors.New("tpm2: only an unrestricted signing key can be kept at a persistent handle")

	// ErrPersistentKeyECDH indicates DeriveKeyECDH was asked to use a key
	// kept at a persistent handle. Such a key is a signing key, and ECDH
	// would load the object from its blobs, not the one at the handle that
	// custody and deletion judge.
	ErrPersistentKeyECDH = errors.New("tpm2: ECDH refused for a key kept at a persistent handle")
)
