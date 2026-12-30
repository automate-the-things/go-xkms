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

//go:build awskms

package awskms

import (
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
)

var (
	// ErrNotInitialized is returned when the KMS client is not initialized.
	ErrNotInitialized = errors.New("awskms: client not initialized")

	// ErrInvalidConfig is returned when the configuration is invalid.
	ErrInvalidConfig = errors.New("awskms: invalid configuration")

	// ErrKeyNotFound is returned when a key is not found in KMS. It is an
	// alias of backend.ErrKeyNotFound so errors.Is(err, backend.ErrKeyNotFound)
	// recognizes it without any wrapping, matching every other backend.
	ErrKeyNotFound = backend.ErrKeyNotFound

	// ErrUnassignedLegacyKey is returned to a tenant whose key name has a
	// metadata record stored under its bare CN before keys were bound to
	// their tenant (go-xkms#2636) that Config.LegacyTenantKeys does not
	// assign to any tenant. It must not satisfy
	// errors.Is(err, backend.ErrKeyNotFound): a get-or-create caller would
	// otherwise create a new key that hides the old one. The operator
	// clears it by assigning the CN to the tenant that created it
	// (legacy_tenant_keys) or, when the key is the operator's own, by
	// listing it in operator_keys. Never assign an operator key to a
	// tenant: that tenant would get full use of it, delete included.
	ErrUnassignedLegacyKey = errors.New("awskms: key stored before tenant binding is not assigned to a tenant (legacy_tenant_keys)")

	// ErrKeyRetrievalFailed is returned when DescribeKey fails for a reason
	// other than the key genuinely not existing -- throttling, a network
	// fault, or an IAM/authorization failure. It must not satisfy
	// errors.Is(err, backend.ErrKeyNotFound): callers use that distinction
	// to decide whether generating a replacement key is safe.
	ErrKeyRetrievalFailed = errors.New("awskms: key retrieval failed")

	// ErrMalformedResponse indicates AWS KMS returned a success response
	// missing a field the backend depends on (e.g. CreateKey without
	// KeyMetadata.KeyId).
	ErrMalformedResponse = errors.New("awskms: malformed AWS KMS response")

	// ErrAdoptedKeyMismatch is returned by AdoptKey when the KMS key under
	// the alias is not the key asked for: another spec, another usage, or a
	// key that is not enabled. No record is written for it.
	ErrAdoptedKeyMismatch = errors.New("awskms: the KMS key under the alias is not the key asked for")

	// ErrUnsupportedKeyType is returned when an unsupported key type is requested.
	ErrUnsupportedKeyType = errors.New("awskms: unsupported key type")

	// ErrInvalidRegion is returned when an invalid AWS region is specified.
	ErrInvalidRegion = errors.New("awskms: invalid region")

	// ErrInvalidKeySpec is returned when an invalid key spec is provided.
	ErrInvalidKeySpec = errors.New("awskms: invalid key spec")

	// ErrKeyAlreadyExists is returned when attempting to create a key that
	// already exists. It is an alias of backend.ErrKeyAlreadyExists so a
	// get-or-generate caller recognizes a lost generate race with
	// errors.Is(err, backend.ErrKeyAlreadyExists), matching every other
	// backend (go-xkms#1599).
	ErrKeyAlreadyExists = backend.ErrKeyAlreadyExists

	// ErrInvalidAlgorithm is returned when an invalid algorithm is specified.
	ErrInvalidAlgorithm = errors.New("awskms: invalid algorithm")

	// ErrSignatureFailed is returned when signature verification fails.
	ErrSignatureFailed = errors.New("awskms: signature verification failed")

	// ErrMetadataStorage is returned when metadata storage operations fail.
	ErrMetadataStorage = errors.New("awskms: metadata storage failed")

	// ErrInvalidKeyID is returned when the key ID format is invalid.
	ErrInvalidKeyID = errors.New("awskms: invalid key ID")
)

// MLDSAProbeError stops the start of a backend because a key named in
// Config.MLDSAProbeKeys failed the probe. Err is ErrUnsupportedKeyType when
// the key is no ML-DSA key and ErrSignatureFailed when its signature does not
// verify; otherwise it wraps what AWS KMS answered.
type MLDSAProbeError struct {
	// KeyID is the key as the configuration names it.
	KeyID string

	// Err is why the key failed.
	Err error
}

// Error implements the error interface.
func (e *MLDSAProbeError) Error() string {
	return "awskms: mldsa_probe_keys: key " + e.KeyID + ": " + e.Err.Error()
}

// Unwrap returns why the key failed.
func (e *MLDSAProbeError) Unwrap() error {
	return e.Err
}
