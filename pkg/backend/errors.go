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

package backend

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
)

var (
	// ErrFileAlreadyExists is returned when attempting to save a file that already exists
	// without the overwrite flag set to true.
	ErrFileAlreadyExists = errors.New("backend: file already exists")

	// ErrFileNotFound is returned when attempting to retrieve a file that does not exist.
	ErrFileNotFound = errors.New("backend: file not found")

	// ErrKeyNotFound is returned when attempting to retrieve a key that does not exist.
	ErrKeyNotFound = errors.New("backend: key not found")

	// ErrKeyAlreadyExists is returned when attempting to generate a key that already exists.
	ErrKeyAlreadyExists = errors.New("backend: key already exists")

	// ErrKeyNotAdopted is returned when a cloud key or secret of the name
	// exists but carries no go-xkms owner, such as one made before owner
	// tags or labels were written (go-xkms#3292). The object is neither
	// absent nor the caller's: it does not satisfy errors.Is(err,
	// ErrKeyNotFound), so a get-or-create caller never makes a second
	// object of the name. A system administrator takes the object under
	// go-xkms with AdoptKey (types.KeyAdopter), naming its tenant; adoption
	// keeps the object's name and material.
	ErrKeyNotAdopted = errors.New("backend: key exists but is not adopted; a system administrator must adopt it with AdoptKey")

	// ErrInvalidKeyType is returned when an invalid or unsupported key type is provided.
	ErrInvalidKeyType = errors.New("backend: invalid key type")

	// ErrInvalidKeyPartition is returned when an invalid partition is requested.
	ErrInvalidKeyPartition = errors.New("backend: invalid key partition")

	// ErrInvalidExtension is returned when an invalid file extension is provided.
	ErrInvalidExtension = errors.New("backend: invalid extension")

	// ErrInvalidAttributes is returned when key attributes are invalid or incomplete.
	ErrInvalidAttributes = errors.New("backend: invalid key attributes")

	// ErrNotSupported is returned when an operation is not supported by the backend.
	// Commonly used by hardware-backed keys that cannot expose raw key material.
	ErrNotSupported = errors.New("backend: operation not supported")

	// ErrInvalidAlgorithm is returned when an invalid or unsupported algorithm is specified.
	ErrInvalidAlgorithm = errors.New("backend: invalid algorithm")

	// ErrSignatureInvalid marks a backend verifier's completed check that
	// found the signature does not verify, as distinct from a fault that
	// kept the check from completing (a device, session or network error).
	// A verifier returns it through RejectSignature, so its own error stays
	// what callers match.
	ErrSignatureInvalid = errors.New("backend: signature invalid")

	// ErrNonceReused is the backend-package name for aead.ErrNonceReuse, the
	// error every backend's Encrypt path returns (through ClaimAEADNonce) when
	// a (key, nonce) pair repeats. It is an alias rather than a distinct
	// sentinel, on purpose: go-xkms#1201 replaced the per-backend
	// AEADSafetyTracker that used to return a backend-local error here with
	// the single, atomic, shared aead.KeyNonceGuard, and a caller checking
	// errors.Is(err, backend.ErrNonceReused) must keep matching what that
	// guard actually returns.
	//
	// Nonce reuse in AEAD encryption (AES-GCM, ChaCha20-Poly1305) is a
	// catastrophic security failure that allows attackers to recover the
	// authentication key and forge messages. When this error occurs, the key
	// should be rotated immediately.
	ErrNonceReused = aead.ErrNonceReuse

	// ErrBytesLimitExceeded is returned when the bytes encrypted with a key exceeds safety limits.
	// For AES-GCM with 96-bit nonces, NIST recommends a limit of 2^32 blocks (~350 GB).
	// When this error occurs, the key should be rotated to maintain cryptographic security.
	ErrBytesLimitExceeded = errors.New("backend: bytes encrypted limit exceeded - key rotation required")

	// ErrInvalidOptions is returned when AEAD options are invalid or incomplete.
	ErrInvalidOptions = errors.New("backend: invalid AEAD options")

	// ErrExportNotSupported is returned when the backend does not support key export.
	// Some backends (e.g., Azure Key Vault) only support import for security reasons.
	ErrExportNotSupported = errors.New("backend: key export not supported")

	// ErrImportNotSupported is returned when the backend does not support key import.
	ErrImportNotSupported = errors.New("backend: key import not supported")

	// ErrKeyNotExportable is returned when attempting to export a key that is not marked as exportable.
	// Hardware-backed keys (TPM with FixedTPM=true, HSM with CKA_EXTRACTABLE=false) cannot be exported.
	ErrKeyNotExportable = errors.New("backend: key is not exportable")

	// ErrOperationNotSupported is returned when a specific operation is not supported by the backend.
	// This is more specific than ErrNotSupported and indicates the operation exists but isn't implemented.
	ErrOperationNotSupported = errors.New("backend: operation not supported by this backend")

	// ErrAsymmetricKeyExportNotAllowed is returned when attempting to export raw key material
	// for an asymmetric key. Exporting raw asymmetric private key material is a security risk
	// and is not permitted. Use ExportKey with wrapping for secure key transport instead.
	ErrAsymmetricKeyExportNotAllowed = errors.New("backend: raw key material export not allowed for asymmetric keys")

	// ErrCallerNonceNotSupported is returned when a caller supplies a nonce to
	// a symmetric Encrypt call on a backend whose encryption always happens
	// remotely -- AWS KMS, GCP KMS, Vault Transit and the paired phone all
	// manage nonce generation themselves and expose no parameter to override
	// it, so a caller-chosen nonce was previously accepted and silently
	// dropped rather than honored. Refusing it outright means a caller
	// relying on its own nonce for AEAD safety learns immediately that this
	// backend does not provide that guarantee, instead of unknowingly
	// encrypting under a nonce the backend chose for itself.
	ErrCallerNonceNotSupported = errors.New("backend: caller-supplied nonce not supported by this backend")

	// ErrExportToUnsupported is returned by ExportKeyTo when a backend cannot
	// wrap key material under a destination-supplied set of import
	// parameters. This is true of every hardware- or provider-bound wrap
	// primitive in this project -- PKCS#11's C_WrapKey, TPM2 duplication, and
	// every cloud KMS's BYOK ceremony all bind wrapping to a key object the
	// backend itself manages, not an arbitrary public key handed to it by a
	// caller -- so those backends refuse with this sentinel rather than
	// silently producing material the destination can never unwrap.
	ErrExportToUnsupported = errors.New("backend: cannot wrap key material for a destination-supplied set of import parameters")
)

// signatureRejection is a verifier's own error for a signature that does
// not verify, marked with ErrSignatureInvalid: errors.Is and errors.As find
// both, and its message is the verifier's.
type signatureRejection struct{ err error }

func (r *signatureRejection) Error() string   { return r.err.Error() }
func (r *signatureRejection) Unwrap() []error { return []error{r.err, ErrSignatureInvalid} }

// RejectSignature marks err, a verifier's error for a completed check that
// found the signature invalid, with ErrSignatureInvalid. A caller tells a
// rejected signature (errors.Is(err, ErrSignatureInvalid)) from a fault
// that kept the check from completing, which it must not report as an
// invalid signature.
func RejectSignature(err error) error {
	if err == nil {
		err = ErrSignatureInvalid
	}
	return &signatureRejection{err: err}
}
