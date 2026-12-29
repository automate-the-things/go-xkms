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

package types

// AlgorithmInfo describes a cryptographic algorithm and the backends that
// support it. It is used by the algorithm discovery endpoint to report
// available capabilities at runtime.
type AlgorithmInfo struct {
	// Algorithm is the canonical algorithm name (e.g., "ECDSA", "RSA", "ML-DSA-65").
	Algorithm string `json:"algorithm"`

	// Curves lists the supported elliptic curves, if applicable (e.g., ["P-256", "P-384"]).
	Curves []string `json:"curves,omitempty"`

	// KeySizes lists the supported key sizes in bits, if applicable (e.g., [2048, 3072, 4096]).
	KeySizes []int `json:"key_sizes,omitempty"`

	// Backends lists the backend identifiers that support this algorithm.
	Backends []string `json:"backends"`

	// PostQuantum indicates whether this algorithm is a post-quantum algorithm.
	PostQuantum bool `json:"post_quantum,omitempty"`
}

// AlgorithmsResponse is the top-level response for the algorithm discovery
// endpoint. It groups algorithms by their primary purpose.
type AlgorithmsResponse struct {
	// Signing lists algorithms available for digital signature operations.
	Signing []AlgorithmInfo `json:"signing"`

	// KeyEncapsulation lists algorithms available for key encapsulation mechanisms.
	KeyEncapsulation []AlgorithmInfo `json:"key_encapsulation"`

	// Signatures lists the signature algorithm names the signing keys
	// above produce (SignatureAlgorithmName; a post-quantum signature is
	// named by its key algorithm, e.g. "ML-DSA-65").
	Signatures []string `json:"signatures,omitempty"`

	// Hashes lists the hash names the build supports (HashName).
	Hashes []string `json:"hashes,omitempty"`

	// AEADs lists the AEAD names the build supports (AEADAlgorithm).
	AEADs []string `json:"aeads,omitempty"`

	// KeyWraps lists the key-wrap names the build supports
	// (KeyWrapAlgorithm).
	KeyWraps []string `json:"key_wraps,omitempty"`

	// Suites lists the key-encapsulation suites the build implements,
	// named "<KEM>/<KDF>/<AEAD>" (docs/crypto-agility/engineering.md §1).
	Suites []string `json:"suites,omitempty"`

	// LUKS2Ciphers, LUKS2KeySizes, LUKS2KDFs and LUKS2Integrity list the
	// LUKS2 volume header values the build formats: cipher specs, volume
	// key sizes in bits, keyslot KDFs and integrity modes ("none" for a
	// volume without one).
	LUKS2Ciphers   []string `json:"luks2_ciphers,omitempty"`
	LUKS2KeySizes  []string `json:"luks2_key_sizes,omitempty"`
	LUKS2KDFs      []string `json:"luks2_kdfs,omitempty"`
	LUKS2Integrity []string `json:"luks2_integrity,omitempty"`

	// OCICryptCiphers lists the ocicrypt image layer ciphers the build
	// encrypts with.
	OCICryptCiphers []string `json:"ocicrypt_ciphers,omitempty"`

	// Allowed is, for an authenticated caller only, the set its tenant may
	// use: per use, the supported names filtered by the operator policy and
	// the tenant's policy (§4). It is absent for an anonymous caller.
	Allowed *AllowedAlgorithms `json:"allowed,omitempty"`
}

// AllowedAlgorithms is the allowed set of an authenticated caller's tenant.
type AllowedAlgorithms struct {
	// Tenant is the tenant whose policy filtered the set.
	Tenant string `json:"tenant"`

	// Uses holds one entry per use of the contract's §3, in its order.
	Uses []AllowedUse `json:"uses"`
}

// AllowedUse is the allowed set of one use.
type AllowedUse struct {
	// Use is the use's name (e.g. "key-service-signature").
	Use string `json:"use"`

	// Allowed lists the names the use may choose, sorted.
	Allowed []string `json:"allowed"`

	// Default is the name chosen when neither side states a preference:
	// the use's default when allowed, else the strongest allowed name. It
	// is empty when nothing is allowed, and for the LUKS2 integrity mode
	// when "none" is not: a volume gets a mode only when the caller names
	// one.
	Default string `json:"default,omitempty"`
}
