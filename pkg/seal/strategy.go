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

// Package seal provides barrier encryption for go-xkms's storage layer.
// Core types (StrategyID, SealingStrategy, SymmetricEncrypter, etc.) are
// defined in go-quicraft/pkg/seal and re-exported here via go-qrdb/sdk/go
// as type aliases, so that go-xkms consumers do not need to import
// go-quicraft or go-qrdb directly.
//
// The Barrier, TenantBarrier, and BarrierRegistry types are thin wrappers
// around go-qrdb/sdk/go to bridge the storage.Backend interface (which
// includes *Options on Put) with go-qrdb's StorageBackend (2-arg Put).
package seal

import (
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// --- Re-exported types from go-qrdb/sdk/go (which re-exports go-quicraft) ---

// StrategyID uniquely identifies a sealing strategy.
type StrategyID = qrdbsdk.StrategyID

// SealingStrategy defines the interface for root key seal/unseal operations.
type SealingStrategy = qrdbsdk.SealingStrategy

// SymmetricEncrypter provides symmetric encryption/decryption operations.
type SymmetricEncrypter = qrdbsdk.SymmetricEncrypter

// Credentials holds authentication material for seal/unseal operations. The
// secret lives in protected memory (*enclave.SealedEnclave), not a []byte.
// Build one with CredentialsFor (borrowed material: request fields, config
// values) or NewCredentials (owned material: consumes and wipes the source
// slice). The zero value means "no credentials supplied".
type Credentials = qrdbsdk.Credentials

// NewCredentials moves a secret into protected memory, WIPING the source
// slice on return. Use only where the caller owns the buffer and will not
// read it again. An empty secret is refused.
var NewCredentials = qrdbsdk.NewCredentials

// CredentialsFor copies a borrowed secret into protected memory, leaving the
// caller's slice intact. An empty secret yields the zero Credentials ("no
// credentials supplied") rather than an error.
var CredentialsFor = qrdbsdk.CredentialsFor

// DestroyCredentials destroys creds' protected secret and returns the error
// the release reports. Call it, typically deferred, once the seal or unseal
// the credential was built for has returned. It is nil-safe: Secret is a
// go-enclave Sealed interface, and the zero Credentials (CredentialsFor's
// answer to an empty secret, or a hardware strategy that takes none) holds a
// nil one, on which creds.Secret.Destroy() panics. go-qrdb's pkg/seal has a
// helper of the same name that only logs the error; its SDK does not
// re-export it.
func DestroyCredentials(creds Credentials) error {
	if creds.Secret == nil {
		return nil
	}
	return creds.Secret.Destroy()
}

// MustCredentials is NewCredentials for fixtures; it panics where
// NewCredentials would return an error.
var MustCredentials = qrdbsdk.MustCredentials

// SealedRootKey is the persisted form of an encrypted root key.
type SealedRootKey = qrdbsdk.SealedRootKey

// ShamirConfig configures Shamir secret sharing for barrier operations.
type ShamirConfig = qrdbsdk.ShamirConfig

// ShamirInitResult contains the output of Shamir initialization.
type ShamirInitResult = qrdbsdk.ShamirInitResult

// QuorumProgress reports the current state of a quorum accumulator.
type QuorumProgress = qrdbsdk.QuorumProgress

// BarrierStatus reports the current state of a Barrier.
type BarrierStatus = qrdbsdk.BarrierStatus

// RecoveryKeyResult contains disaster recovery key output.
type RecoveryKeyResult = qrdbsdk.RecoveryKeyResult

// RootToken is a one-time administrative token derived from the master key.
type RootToken = qrdbsdk.RootToken

// MemoryBackend is an in-memory StorageBackend implementation.
type MemoryBackend = qrdbsdk.MemoryBackend

// NamespacedBackend wraps a StorageBackend with a key prefix for isolation.
type NamespacedBackend = qrdbsdk.NamespacedBackend

// ShamirStrategy provides M-of-N threshold secret sharing for root key
// protection.
type ShamirStrategy = qrdbsdk.ShamirStrategy

// --- Re-exported constructors ---

// NewMemoryBackend creates a new in-memory storage backend.
var NewMemoryBackend = qrdbsdk.NewMemoryBackend

// NewNamespacedBackend creates a storage backend with a key prefix.
var NewNamespacedBackend = qrdbsdk.NewNamespacedBackend

// --- Re-exported constants ---

// Hardware/cloud strategy IDs are OWNED by go-xkms — it is the layer that
// implements them (strategy_tpm2.go / strategy_pkcs11.go / strategy_cloud.go).
// They are canonical string values (type StrategyID, aliased from the qrdb/
// quicraft namespace). go-qrdb owns `shamir`; go-quicraft owns `none`/
// `passphrase`. There is no implicit preference-order default — strategy
// selection is always explicit.
const (
	// StrategyTPM2 uses TPM 2.0 hardware for root key protection.
	StrategyTPM2 StrategyID = "tpm2"

	// StrategyPKCS11 uses PKCS#11 HSM tokens for root key protection.
	StrategyPKCS11 StrategyID = "pkcs11"

	// StrategyAWSKMS uses AWS Key Management Service for root key protection.
	StrategyAWSKMS StrategyID = "awskms"

	// StrategyGCPKMS uses Google Cloud KMS for root key protection.
	StrategyGCPKMS StrategyID = "gcpkms"

	// StrategyAzureKV uses Azure Key Vault for root key protection.
	StrategyAzureKV StrategyID = "azurekv"

	// StrategyVault uses HashiCorp Vault for root key protection.
	StrategyVault StrategyID = "vault"
)

const (
	// StrategyShamir splits the root key into M-of-N Shamir shares (owned by go-qrdb).
	StrategyShamir = qrdbsdk.StrategyShamir

	// StrategyPassphrase uses password-based encryption (owned by go-quicraft L1).
	StrategyPassphrase = qrdbsdk.StrategyPassphrase

	// StrategyNone disables barrier encryption entirely (owned by go-quicraft L1).
	StrategyNone = qrdbsdk.StrategyNone

	// DefaultQuorumTTL is the default time-to-live for a quorum accumulator
	// session, re-exported from go-quicraft via go-qrdb.
	DefaultQuorumTTL = qrdbsdk.DefaultQuorumTTL
)

// sealedRootKeyVersion is the format version for SealedRootKey blobs.
const sealedRootKeyVersion = 1
