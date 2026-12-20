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

import (
	"crypto/x509"
	"fmt"
	"strings"
)

// =============================================================================
// Key Algorithm String Constants
// =============================================================================
// These string constants match Go standard library naming conventions and
// provide consistent algorithm identifiers throughout the codebase.

// KeyAlgorithmString represents asymmetric key algorithm identifiers.
// These match x509.PublicKeyAlgorithm values in string form.
type KeyAlgorithmString string

const (
	// AlgorithmRSA represents RSA public key algorithm.
	// Maps to x509.RSA.
	AlgorithmRSA KeyAlgorithmString = "RSA"

	// AlgorithmECDSA represents ECDSA public key algorithm.
	// Maps to x509.ECDSA.
	AlgorithmECDSA KeyAlgorithmString = "ECDSA"

	// AlgorithmEd25519 represents Ed25519 public key algorithm.
	// Maps to x509.Ed25519.
	AlgorithmEd25519 KeyAlgorithmString = "Ed25519"

	// AlgorithmDSA represents DSA public key algorithm (legacy).
	// Maps to x509.DSA.
	AlgorithmDSA KeyAlgorithmString = "DSA"

	// AlgorithmSymmetric represents symmetric key algorithms.
	AlgorithmSymmetric KeyAlgorithmString = "Symmetric"

	// AlgorithmAES represents AES symmetric encryption.
	AlgorithmAES KeyAlgorithmString = "AES"
)

// String returns the string representation.
func (a KeyAlgorithmString) String() string {
	return string(a)
}

// Lower returns the lowercase form of the algorithm string.
func (a KeyAlgorithmString) Lower() string {
	return strings.ToLower(string(a))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (a KeyAlgorithmString) Equals(s string) bool {
	return strings.EqualFold(string(a), s)
}

// ToX509 converts the KeyAlgorithmString to x509.PublicKeyAlgorithm.
func (a KeyAlgorithmString) ToX509() x509.PublicKeyAlgorithm {
	switch {
	case a.Equals(string(AlgorithmRSA)):
		return x509.RSA
	case a.Equals(string(AlgorithmECDSA)):
		return x509.ECDSA
	case a.Equals(string(AlgorithmEd25519)):
		return x509.Ed25519
	case a.Equals(string(AlgorithmDSA)):
		return x509.DSA
	default:
		return x509.UnknownPublicKeyAlgorithm
	}
}

// =============================================================================
// Curve Name Constants
// =============================================================================
// Curve names follow NIST naming conventions (P-256, P-384, P-521).

// EllipticCurve represents elliptic curve identifiers.
type EllipticCurve string

const (
	// CurveP224 is NIST P-224 curve (secp224r1).
	CurveP224 EllipticCurve = "P-224"

	// CurveP256 is NIST P-256 curve (secp256r1, prime256v1).
	// This is the most commonly used curve for ECDSA.
	CurveP256 EllipticCurve = "P-256"

	// CurveP384 is NIST P-384 curve (secp384r1).
	CurveP384 EllipticCurve = "P-384"

	// CurveP521 is NIST P-521 curve (secp521r1).
	CurveP521 EllipticCurve = "P-521"

	// CurveSecp256k1 is the secp256k1 curve used in Bitcoin/Ethereum.
	CurveSecp256k1 EllipticCurve = "secp256k1"

	// CurveX25519 is Curve25519 for key agreement (X25519).
	CurveX25519 EllipticCurve = "X25519"

	// CurveEd25519 is the Edwards curve used for Ed25519 signatures.
	CurveEd25519 EllipticCurve = "Ed25519"
)

// String returns the string representation.
func (c EllipticCurve) String() string {
	return string(c)
}

// Lower returns the lowercase form of the curve name.
func (c EllipticCurve) Lower() string {
	return strings.ToLower(string(c))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (c EllipticCurve) Equals(s string) bool {
	return strings.EqualFold(string(c), s)
}

// =============================================================================
// Hash Algorithm String Constants
// =============================================================================
// Hash names follow the standard library crypto.Hash naming with dashes.

// HashName represents hash algorithm identifiers.
type HashName string

const (
	// HashMD4 is MD4 (legacy, insecure).
	HashMD4 HashName = "MD4"

	// HashMD5 is MD5 (legacy, insecure).
	HashMD5 HashName = "MD5"

	// HashSHA1 is SHA-1 (legacy, use SHA-256+ for new applications).
	HashSHA1 HashName = "SHA-1"

	// HashSHA224 is SHA-224.
	HashSHA224 HashName = "SHA-224"

	// HashSHA256 is SHA-256 (recommended minimum).
	HashSHA256 HashName = "SHA-256"

	// HashSHA384 is SHA-384.
	HashSHA384 HashName = "SHA-384"

	// HashSHA512 is SHA-512.
	HashSHA512 HashName = "SHA-512"

	// HashSHA512_224 is SHA-512/224.
	HashSHA512_224 HashName = "SHA-512/224"

	// HashSHA512_256 is SHA-512/256.
	HashSHA512_256 HashName = "SHA-512/256"

	// HashSHA3_224 is SHA3-224.
	HashSHA3_224 HashName = "SHA3-224"

	// HashSHA3_256 is SHA3-256.
	HashSHA3_256 HashName = "SHA3-256"

	// HashSHA3_384 is SHA3-384.
	HashSHA3_384 HashName = "SHA3-384"

	// HashSHA3_512 is SHA3-512.
	HashSHA3_512 HashName = "SHA3-512"

	// HashBLAKE2s_256 is BLAKE2s-256.
	HashBLAKE2s_256 HashName = "BLAKE2s-256"

	// HashBLAKE2b_256 is BLAKE2b-256.
	HashBLAKE2b_256 HashName = "BLAKE2b-256"

	// HashBLAKE2b_384 is BLAKE2b-384.
	HashBLAKE2b_384 HashName = "BLAKE2b-384"

	// HashBLAKE2b_512 is BLAKE2b-512.
	HashBLAKE2b_512 HashName = "BLAKE2b-512"
)

// String returns the string representation.
func (h HashName) String() string {
	return string(h)
}

// Lower returns the lowercase form of the hash name.
func (h HashName) Lower() string {
	return strings.ToLower(string(h))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (h HashName) Equals(s string) bool {
	return strings.EqualFold(string(h), s)
}

// =============================================================================
// Signature Algorithm String Constants
// =============================================================================
// Signature algorithm names follow x509.SignatureAlgorithm naming conventions.

// SignatureAlgorithmName represents signature algorithm identifiers.
type SignatureAlgorithmName string

const (
	// SigMD2WithRSA is MD2-RSA (legacy, insecure).
	SigMD2WithRSA SignatureAlgorithmName = "MD2-RSA"

	// SigMD5WithRSA is MD5-RSA (legacy, insecure).
	SigMD5WithRSA SignatureAlgorithmName = "MD5-RSA"

	// SigSHA1WithRSA is SHA1-RSA (legacy).
	SigSHA1WithRSA SignatureAlgorithmName = "SHA1-RSA"

	// SigSHA256WithRSA is SHA256-RSA (RSASSA-PKCS1-v1_5).
	SigSHA256WithRSA SignatureAlgorithmName = "SHA256-RSA"

	// SigSHA384WithRSA is SHA384-RSA (RSASSA-PKCS1-v1_5).
	SigSHA384WithRSA SignatureAlgorithmName = "SHA384-RSA"

	// SigSHA512WithRSA is SHA512-RSA (RSASSA-PKCS1-v1_5).
	SigSHA512WithRSA SignatureAlgorithmName = "SHA512-RSA"

	// SigSHA256WithRSAPSS is SHA256-RSA-PSS (RSASSA-PSS).
	SigSHA256WithRSAPSS SignatureAlgorithmName = "SHA256-RSA-PSS"

	// SigSHA384WithRSAPSS is SHA384-RSA-PSS (RSASSA-PSS).
	SigSHA384WithRSAPSS SignatureAlgorithmName = "SHA384-RSA-PSS"

	// SigSHA512WithRSAPSS is SHA512-RSA-PSS (RSASSA-PSS).
	SigSHA512WithRSAPSS SignatureAlgorithmName = "SHA512-RSA-PSS"

	// SigDSAWithSHA1 is DSA-SHA1 (legacy).
	SigDSAWithSHA1 SignatureAlgorithmName = "DSA-SHA1"

	// SigDSAWithSHA256 is DSA-SHA256.
	SigDSAWithSHA256 SignatureAlgorithmName = "DSA-SHA256"

	// SigECDSAWithSHA1 is ECDSA-SHA1 (legacy).
	SigECDSAWithSHA1 SignatureAlgorithmName = "ECDSA-SHA1"

	// SigECDSAWithSHA256 is ECDSA-SHA256.
	SigECDSAWithSHA256 SignatureAlgorithmName = "ECDSA-SHA256"

	// SigECDSAWithSHA384 is ECDSA-SHA384.
	SigECDSAWithSHA384 SignatureAlgorithmName = "ECDSA-SHA384"

	// SigECDSAWithSHA512 is ECDSA-SHA512.
	SigECDSAWithSHA512 SignatureAlgorithmName = "ECDSA-SHA512"

	// SigEd25519 is Ed25519 (pure EdDSA, no pre-hashing).
	SigEd25519 SignatureAlgorithmName = "Ed25519"

	// SigUnsupported names UnsupportedSignatureAlgorithm. It is in no
	// algorithm registry, so a key reported with it is refused wherever a
	// scheme is looked up.
	SigUnsupported SignatureAlgorithmName = "unsupported"
)

// UnsupportedSignatureAlgorithm is reported for a key whose signature scheme
// is fixed by its backend but cannot be used here: the scheme has no x509
// name (raw PKCS#1, for example), or the version that would sign cannot be
// read (destroyed, or its public key unreadable). It differs from
// x509.UnknownSignatureAlgorithm, which means the scheme is chosen per
// operation; a caller must refuse such a key, never default its scheme.
const UnsupportedSignatureAlgorithm x509.SignatureAlgorithm = -1

// String returns the string representation.
func (s SignatureAlgorithmName) String() string {
	return string(s)
}

// Lower returns the lowercase form of the signature algorithm name.
func (s SignatureAlgorithmName) Lower() string {
	return strings.ToLower(string(s))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (s SignatureAlgorithmName) Equals(other string) bool {
	return strings.EqualFold(string(s), other)
}

// ToX509 converts to x509.SignatureAlgorithm.
func (s SignatureAlgorithmName) ToX509() x509.SignatureAlgorithm {
	switch s {
	case SigMD2WithRSA:
		return x509.MD2WithRSA
	case SigMD5WithRSA:
		return x509.MD5WithRSA
	case SigSHA1WithRSA:
		return x509.SHA1WithRSA
	case SigSHA256WithRSA:
		return x509.SHA256WithRSA
	case SigSHA384WithRSA:
		return x509.SHA384WithRSA
	case SigSHA512WithRSA:
		return x509.SHA512WithRSA
	case SigSHA256WithRSAPSS:
		return x509.SHA256WithRSAPSS
	case SigSHA384WithRSAPSS:
		return x509.SHA384WithRSAPSS
	case SigSHA512WithRSAPSS:
		return x509.SHA512WithRSAPSS
	case SigDSAWithSHA1:
		return x509.DSAWithSHA1
	case SigDSAWithSHA256:
		return x509.DSAWithSHA256
	case SigECDSAWithSHA1:
		return x509.ECDSAWithSHA1
	case SigECDSAWithSHA256:
		return x509.ECDSAWithSHA256
	case SigECDSAWithSHA384:
		return x509.ECDSAWithSHA384
	case SigECDSAWithSHA512:
		return x509.ECDSAWithSHA512
	case SigEd25519:
		return x509.PureEd25519
	case SigUnsupported:
		// The scheme is fixed and unusable: never the per-operation
		// x509.UnknownSignatureAlgorithm.
		return UnsupportedSignatureAlgorithm
	default:
		return x509.UnknownSignatureAlgorithm
	}
}

// =============================================================================
// AEAD Algorithm String Constants
// =============================================================================
// AEAD (Authenticated Encryption with Associated Data) algorithm names.

// AEADAlgorithm represents AEAD algorithm identifiers.
type AEADAlgorithm string

const (
	// AEADAES128GCM is AES-128 in GCM mode.
	AEADAES128GCM AEADAlgorithm = "AES-128-GCM"

	// AEADAES192GCM is AES-192 in GCM mode.
	AEADAES192GCM AEADAlgorithm = "AES-192-GCM"

	// AEADAES256GCM is AES-256 in GCM mode (recommended).
	AEADAES256GCM AEADAlgorithm = "AES-256-GCM"

	// AEADChaCha20Poly1305 is ChaCha20 with Poly1305 MAC.
	AEADChaCha20Poly1305 AEADAlgorithm = "ChaCha20-Poly1305"

	// AEADXChaCha20Poly1305 is XChaCha20 with Poly1305 MAC (extended nonce).
	AEADXChaCha20Poly1305 AEADAlgorithm = "XChaCha20-Poly1305"
)

// String returns the string representation.
func (a AEADAlgorithm) String() string {
	return string(a)
}

// Lower returns the lowercase form of the AEAD algorithm name.
func (a AEADAlgorithm) Lower() string {
	return strings.ToLower(string(a))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (a AEADAlgorithm) Equals(s string) bool {
	return strings.EqualFold(string(a), s)
}

// ToSymmetricAlgorithm converts to SymmetricAlgorithm (internal format).
func (a AEADAlgorithm) ToSymmetricAlgorithm() SymmetricAlgorithm {
	switch a {
	case AEADAES128GCM:
		return SymmetricAES128GCM
	case AEADAES192GCM:
		return SymmetricAES192GCM
	case AEADAES256GCM:
		return SymmetricAES256GCM
	case AEADChaCha20Poly1305:
		return SymmetricChaCha20Poly1305
	case AEADXChaCha20Poly1305:
		return SymmetricXChaCha20Poly1305
	default:
		return ""
	}
}

// =============================================================================
// Key Wrapping Algorithm Constants
// =============================================================================
// Key wrapping algorithms for import/export operations.

// KeyWrapAlgorithm represents key wrapping algorithm identifiers.
type KeyWrapAlgorithm string

const (
	// WrapRSAOAEPSHA1 is RSA-OAEP with SHA-1 (legacy).
	WrapRSAOAEPSHA1 KeyWrapAlgorithm = "RSAES_OAEP_SHA_1"

	// WrapRSAOAEPSHA256 is RSA-OAEP with SHA-256 (recommended).
	WrapRSAOAEPSHA256 KeyWrapAlgorithm = "RSAES_OAEP_SHA_256"

	// WrapRSAAESKWSHA1 is RSA-AES-KEY-WRAP with SHA-1 (legacy).
	WrapRSAAESKWSHA1 KeyWrapAlgorithm = "RSA_AES_KEY_WRAP_SHA_1"

	// WrapRSAAESKWSHA256 is RSA-AES-KEY-WRAP with SHA-256.
	WrapRSAAESKWSHA256 KeyWrapAlgorithm = "RSA_AES_KEY_WRAP_SHA_256"

	// WrapAESKWP is AES Key Wrap with Padding (RFC 5649).
	WrapAESKWP KeyWrapAlgorithm = "AES_KWP"

	// WrapAES128KWP is AES-128 Key Wrap with Padding.
	WrapAES128KWP KeyWrapAlgorithm = "AES_128_KWP"

	// WrapAES256KWP is AES-256 Key Wrap with Padding.
	WrapAES256KWP KeyWrapAlgorithm = "AES_256_KWP"

	// The following name mechanisms PKCS#11 exposes through C_WrapKey /
	// C_UnwrapKey that previously had no canonical name. Without one, the
	// PKCS#11 module had to invent its own lowercase vocabulary ("aes-kw",
	// "rsa-pkcs", ...) that no other transport spoke, and the service had to
	// translate between the two. These close that gap so there is exactly one
	// wrap-algorithm vocabulary in the project.

	// WrapAESKW is AES Key Wrap WITHOUT padding (RFC 3394, CKM_AES_KEY_WRAP).
	// Distinct from WrapAESKWP: it has no Alternative Initial Value and
	// therefore only wraps material that is already a multiple of 8 bytes.
	WrapAESKW KeyWrapAlgorithm = "AES_KW"

	// WrapAESGCM is AES-GCM used as a key-wrapping construction
	// (CKM_AES_GCM). The nonce and authentication tag travel with the wrapped
	// blob, since a wrapped key is carried as a single opaque value.
	WrapAESGCM KeyWrapAlgorithm = "AES_GCM"

	// WrapAESCBC is AES-CBC without padding (CKM_AES_CBC).
	WrapAESCBC KeyWrapAlgorithm = "AES_CBC"

	// WrapAESCBCPad is AES-CBC with PKCS#7 padding (CKM_AES_CBC_PAD).
	WrapAESCBCPad KeyWrapAlgorithm = "AES_CBC_PAD"

	// WrapRSAPKCS1v15 is RSA PKCS#1 v1.5 encryption (CKM_RSA_PKCS).
	// Retained because PKCS#11 applications request it; prefer an OAEP
	// algorithm for new deployments.
	WrapRSAPKCS1v15 KeyWrapAlgorithm = "RSA_PKCS1_V1_5"

	// WrapRSAOAEPSHA384 and WrapRSAOAEPSHA512 let a caller select an OAEP
	// digest the older vocabulary could not express. The PKCS#11 module reads
	// the digest from CK_RSA_PKCS_OAEP_PARAMS.hashAlg and names it here, so
	// the choice rides in the algorithm name rather than needing a separate
	// hash field on the request.
	WrapRSAOAEPSHA384 KeyWrapAlgorithm = "RSAES_OAEP_SHA_384"
	WrapRSAOAEPSHA512 KeyWrapAlgorithm = "RSAES_OAEP_SHA_512"
)

// String returns the string representation.
func (w KeyWrapAlgorithm) String() string {
	return string(w)
}

// Lower returns the lowercase form of the key wrap algorithm name.
func (w KeyWrapAlgorithm) Lower() string {
	return strings.ToLower(string(w))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (w KeyWrapAlgorithm) Equals(s string) bool {
	return strings.EqualFold(string(w), s)
}

// =============================================================================
// CLI Key Type Constants
// =============================================================================
// Key type identifiers used in CLI commands and API requests.

// CLIKeyType represents key type identifiers for CLI operations.
type CLIKeyType string

const (
	// CLIKeyTypeTLS is for TLS certificate keys.
	CLIKeyTypeTLS CLIKeyType = "tls"

	// CLIKeyTypeSigning is for digital signature keys.
	CLIKeyTypeSigning CLIKeyType = "signing"

	// CLIKeyTypeEncryption is for asymmetric encryption keys.
	CLIKeyTypeEncryption CLIKeyType = "encryption"

	// CLIKeyTypeAES is for AES symmetric encryption keys.
	CLIKeyTypeAES CLIKeyType = "aes"

	// CLIKeyTypeHMAC is for HMAC keys.
	CLIKeyTypeHMAC CLIKeyType = "hmac"

	// CLIKeyTypeSecret is for generic secret keys.
	CLIKeyTypeSecret CLIKeyType = "secret"
)

// String returns the string representation.
func (k CLIKeyType) String() string {
	return string(k)
}

// Lower returns the lowercase form of the CLI key type.
func (k CLIKeyType) Lower() string {
	return strings.ToLower(string(k))
}

// Equals performs case-insensitive comparison for protocol compatibility.
func (k CLIKeyType) Equals(s string) bool {
	return strings.EqualFold(string(k), s)
}

// ToKeyType converts CLI key type to internal KeyType.
func (k CLIKeyType) ToKeyType() KeyType {
	switch k {
	case CLIKeyTypeTLS:
		return KeyTypeTLS
	case CLIKeyTypeSigning:
		return KeyTypeSigning
	case CLIKeyTypeEncryption:
		return KeyTypeEncryption
	case CLIKeyTypeAES:
		return KeyTypeSecret
	case CLIKeyTypeHMAC:
		return KeyTypeHMAC
	case CLIKeyTypeSecret:
		return KeyTypeSecret
	default:
		return 0
	}
}

// =============================================================================
// Key Type String Constants (YAML/Config level)
// =============================================================================
// KeyTypeString represents key type identifiers used in YAML/JSON configuration.
// These are converted to the internal KeyType enum via ParseKeyType().

// KeyTypeString represents key type string identifiers for configuration.
type KeyTypeString string

const (
	KeyTypeStringAttestation KeyTypeString = "attestation"
	KeyTypeStringCA          KeyTypeString = "ca"
	KeyTypeStringEncryption  KeyTypeString = "encryption"
	KeyTypeStringEndorsement KeyTypeString = "endorsement"
	KeyTypeStringHMAC        KeyTypeString = "hmac"
	KeyTypeStringIDevID      KeyTypeString = "idevid"
	KeyTypeStringLDevID      KeyTypeString = "ldevid"
	KeyTypeStringSecret      KeyTypeString = "secret"
	KeyTypeStringSigning     KeyTypeString = "signing"
	KeyTypeStringStorage     KeyTypeString = "storage"
	KeyTypeStringTLS         KeyTypeString = "tls"
	KeyTypeStringTPM         KeyTypeString = "tpm"
)

// String returns the string representation.
func (k KeyTypeString) String() string {
	return string(k)
}

// Lower returns the lowercase form.
func (k KeyTypeString) Lower() string {
	return strings.ToLower(string(k))
}

// Equals performs case-insensitive comparison.
func (k KeyTypeString) Equals(s string) bool {
	return strings.EqualFold(string(k), s)
}

// ParseKeyTypeString converts a string to KeyTypeString.
func ParseKeyTypeString(s string) KeyTypeString {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "attestation":
		return KeyTypeStringAttestation
	case "ca":
		return KeyTypeStringCA
	case "encryption":
		return KeyTypeStringEncryption
	case "endorsement":
		return KeyTypeStringEndorsement
	case "hmac":
		return KeyTypeStringHMAC
	case "idevid":
		return KeyTypeStringIDevID
	case "ldevid":
		return KeyTypeStringLDevID
	case "secret":
		return KeyTypeStringSecret
	case "signing":
		return KeyTypeStringSigning
	case "storage":
		return KeyTypeStringStorage
	case "tls":
		return KeyTypeStringTLS
	case "tpm":
		return KeyTypeStringTPM
	default:
		return ""
	}
}

// =============================================================================
// RSA Key Size Constants
// =============================================================================
// Standard RSA key sizes.

const (
	// RSAKeySize2048 is 2048-bit RSA (minimum recommended).
	RSAKeySize2048 = 2048

	// RSAKeySize3072 is 3072-bit RSA (recommended for longer security).
	RSAKeySize3072 = 3072

	// RSAKeySize4096 is 4096-bit RSA (high security).
	RSAKeySize4096 = 4096
)

// RSAKeySizeError reports that a requested RSA modulus size falls outside
// the range this project permits any backend to generate or import.
//
// NIST SP 800-131A Rev. 2 and the CA/Browser Forum Baseline Requirements
// both retire RSA moduli under 2048 bits, so RSAKeySize2048 is the floor
// every code path in go-xkms enforces.
//
// RSAKeySize4096 is the ceiling. It is not an arbitrary "safe-looking"
// number: it is the largest modulus every backend this project actually
// ships will generate. AWS KMS, Azure Key Vault and GCP Cloud KMS each cap
// asymmetric RSA CMKs at 4096 bits; a TPM 2.0 device generates at most
// 2048 or 3072 bits in practice; and the PKCS#11 module's own
// CKM_RSA_PKCS_KEY_PAIR_GEN advertises 4096 as ulMaxKeySize
// (pkg/pkcs11/module/mechanism.go's rsaModulusBitsMax) after a prior 16384
// advertisement let a single C_GenerateKeyPair call exhaust the daemon's
// memory. rsa.GenerateKey's cost grows with the cube of the modulus and
// offers no cancellation, so an unbounded caller-chosen size let one
// request pin a CPU core for minutes to hours (go-xkms#1260); the ceiling
// is set to the largest size this stack's backends actually produce rather
// than a larger value nothing here can use.
//
// ValidateRSAKeySize is the one place both bounds are written down
// (go-xkms#1204, go-xkms#1260): KeyAttributes.Validate, the PKCS#11 and TPM
// backends' own RSA generation, and the composite Backend's GenerateRSA all
// call it instead of each repeating the literal 2048 or 4096.
type RSAKeySizeError struct {
	// Requested is the modulus size in bits the caller asked for.
	Requested int
}

// Error implements the error interface.
func (e *RSAKeySizeError) Error() string {
	if e.Requested > RSAKeySize4096 {
		return fmt.Sprintf("types: RSA key size must be at most %d bits, got %d", RSAKeySize4096, e.Requested)
	}
	return fmt.Sprintf("types: RSA key size must be at least %d bits, got %d", RSAKeySize2048, e.Requested)
}

// ValidateRSAKeySize refuses an RSA modulus size outside
// [RSAKeySize2048, RSAKeySize4096].
//
// It performs no substitution: a zero size (meaning "the caller named
// none") is refused exactly like any other out-of-range value. A call site
// that wants zero to select the RSAKeySize2048 default resolves that itself
// before calling ValidateRSAKeySize, the way applyAsymmetricAlgorithm
// already does for the RPC surface -- this function's only job is judging
// the size that is actually about to be used.
//
// The ceiling matters as much as the floor: rsa.GenerateKey cannot be
// cancelled and its cost grows with the cube of the modulus size, so
// admitting an oversized request (e.g. 65536 bits) lets one caller pin a
// CPU core for minutes to hours (go-xkms#1260).
func ValidateRSAKeySize(bits int) error {
	if bits < RSAKeySize2048 || bits > RSAKeySize4096 {
		return &RSAKeySizeError{Requested: bits}
	}
	return nil
}

// =============================================================================
// AES Key Size Constants
// =============================================================================
// Standard AES key sizes in bits.

const (
	// AESKeySize128 is 128-bit AES.
	AESKeySize128 = 128

	// AESKeySize192 is 192-bit AES.
	AESKeySize192 = 192

	// AESKeySize256 is 256-bit AES (recommended).
	AESKeySize256 = 256
)

// =============================================================================
// Algorithm Parsing Helpers
// =============================================================================

// ParseAEADAlgorithm converts a string to AEADAlgorithm.
func ParseAEADAlgorithm(s string) AEADAlgorithm {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")

	switch s {
	case "aes-128-gcm", "aes128-gcm", "aes128gcm":
		return AEADAES128GCM
	case "aes-192-gcm", "aes192-gcm", "aes192gcm":
		return AEADAES192GCM
	case "aes-256-gcm", "aes256-gcm", "aes256gcm":
		return AEADAES256GCM
	case "chacha20-poly1305", "chacha20poly1305":
		return AEADChaCha20Poly1305
	case "xchacha20-poly1305", "xchacha20poly1305":
		return AEADXChaCha20Poly1305
	default:
		return ""
	}
}

// ParseCLIKeyType converts a string to CLIKeyType.
func ParseCLIKeyType(s string) CLIKeyType {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "tls":
		return CLIKeyTypeTLS
	case "signing":
		return CLIKeyTypeSigning
	case "encryption":
		return CLIKeyTypeEncryption
	case "aes":
		return CLIKeyTypeAES
	case "hmac":
		return CLIKeyTypeHMAC
	case "secret":
		return CLIKeyTypeSecret
	default:
		return ""
	}
}

// ParseKeyAlgorithmString converts a string to KeyAlgorithmString.
func ParseKeyAlgorithmString(s string) KeyAlgorithmString {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "rsa":
		return AlgorithmRSA
	case "ecdsa", "ec", "ecc":
		return AlgorithmECDSA
	case "ed25519":
		return AlgorithmEd25519
	case "dsa":
		return AlgorithmDSA
	default:
		return ""
	}
}

// ParseEllipticCurve converts a string to EllipticCurve.
func ParseEllipticCurve(s string) EllipticCurve {
	s = strings.ToUpper(strings.TrimSpace(s))
	switch s {
	case "P-224", "P224", "SECP224R1":
		return CurveP224
	case "P-256", "P256", "SECP256R1", "PRIME256V1":
		return CurveP256
	case "P-384", "P384", "SECP384R1":
		return CurveP384
	case "P-521", "P521", "SECP521R1":
		return CurveP521
	case "SECP256K1":
		return CurveSecp256k1
	case "X25519":
		return CurveX25519
	case "ED25519":
		return CurveEd25519
	default:
		return ""
	}
}

// ParseHashName converts a string to HashName.
func ParseHashName(s string) HashName {
	s = strings.ToUpper(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")

	switch s {
	case "MD4":
		return HashMD4
	case "MD5":
		return HashMD5
	case "SHA-1", "SHA1":
		return HashSHA1
	case "SHA-224", "SHA224":
		return HashSHA224
	case "SHA-256", "SHA256":
		return HashSHA256
	case "SHA-384", "SHA384":
		return HashSHA384
	case "SHA-512", "SHA512":
		return HashSHA512
	case "SHA-512/224", "SHA512-224":
		return HashSHA512_224
	case "SHA-512/256", "SHA512-256":
		return HashSHA512_256
	case "SHA3-224":
		return HashSHA3_224
	case "SHA3-256":
		return HashSHA3_256
	case "SHA3-384":
		return HashSHA3_384
	case "SHA3-512":
		return HashSHA3_512
	case "BLAKE2S-256":
		return HashBLAKE2s_256
	case "BLAKE2B-256":
		return HashBLAKE2b_256
	case "BLAKE2B-384":
		return HashBLAKE2b_384
	case "BLAKE2B-512":
		return HashBLAKE2b_512
	default:
		return ""
	}
}

// IsValidAEADAlgorithm returns true if the string is a valid AEAD algorithm.
func IsValidAEADAlgorithm(s string) bool {
	return ParseAEADAlgorithm(s) != ""
}

// IsValidCLIKeyType returns true if the string is a valid CLI key type.
func IsValidCLIKeyType(s string) bool {
	return ParseCLIKeyType(s) != ""
}
