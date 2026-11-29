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

package xkms

import (
	"crypto/elliptic"
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// KeyID represents a unified key identifier in the extended format "backend:type:algo:keyname".
// It provides a complete, human-readable way to reference keys across all backends.
//
// Format: backend:type:algo:keyname
//
// All segments except keyname are optional. Users can omit segments by leaving them empty:
//   - "my-key" - shorthand for just keyname (uses defaults)
//   - ":::my-key" - explicit form of above
//   - "pkcs11:::my-key" - specify backend only
//   - "pkcs11:signing::my-key" - specify backend and type
//   - "pkcs11:signing:ecdsa-p256:my-key" - full specification
//   - "::rsa:my-key" - specify algorithm only
//
// Examples of full Key IDs:
//   - software:signing:rsa:server-key
//   - pkcs11:signing:ecdsa-p256:hsm-key
//   - tpm2:attestation:rsa:device-attestation
//   - awskms:encryption:aes256-gcm:prod-key
type KeyID string

// String returns the string representation of the KeyID.
func (k KeyID) String() string {
	return string(k)
}

// Key ID validation errors
var (
	// ErrInvalidKeyIDFormat indicates the Key ID doesn't match "backend:type:algo:keyname" format.
	ErrInvalidKeyIDFormat = errors.New("keystore: invalid key ID format - expected 'backend:type:algo:keyname'")

	// ErrInvalidBackendType indicates an unrecognized backend type.
	ErrInvalidBackendType = errors.New("keystore: invalid backend type")

	// ErrBackendMismatch indicates the Key ID references a different backend.
	ErrBackendMismatch = errors.New("keystore: key ID backend does not match keystore backend")

	// ErrInvalidKeyName indicates the keyname component is invalid.
	ErrInvalidKeyName = errors.New("keystore: invalid key name")

	// ErrKeyIDTooLong indicates the Key ID exceeds maximum length.
	ErrKeyIDTooLong = errors.New("keystore: key ID too long (max 512 characters)")
)

const (
	// maxKeyIDLength is the maximum allowed length for a Key ID.
	maxKeyIDLength = 512

	// maxKeyNameLength is the maximum allowed length for a key name.
	maxKeyNameLength = 255
)

// validBackends contains all supported backend types for Key IDs.
var validBackends = map[string]bool{
	"software": true, // Unified software backend (asymmetric + symmetric)
	"pkcs11":   true, // PKCS#11 Hardware Security Module
	"tpm2":     true, // Trusted Platform Module 2.0
	"awskms":   true, // AWS Key Management Service
	"gcpkms":   true, // Google Cloud KMS
	"azurekv":  true, // Azure Key Vault
	"vault":    true, // HashiCorp Vault
	"quantum":  true, // Post-quantum cryptography (ML-DSA, ML-KEM)
	"frost":    true, // FROST threshold signatures (RFC 9591)
}

// keynameRegex validates keyname characters (alphanumeric, hyphens, underscores, dots).
var keynameRegex = regexp.MustCompile(`^[a-zA-Z0-9_.\-]+$`)

// ParseKeyID parses an extended Key ID into its components.
//
// The Key ID format is: backend:type:algo:keyname
// - backend: One of the supported backend types (case-insensitive), or empty for default
// - type: The key type (signing, encryption, attestation, etc.), or empty for any
// - algo: The algorithm (rsa, ecdsa-p256, ed25519, aes256-gcm, etc.), or empty for any
// - keyname: The key's identifier within that backend (alphanumeric, hyphens, underscores, dots)
//
// Shorthand: If the input contains no colons, it is treated as just the keyname.
// This allows users to specify "my-key" instead of ":::my-key".
//
// Optional segments: Any segment except keyname can be empty (e.g., "pkcs11:::my-key").
// Empty segments are returned as empty strings, allowing the caller to apply defaults.
//
// Returns the components (backend, type, algo, keyname) and any error.
// Empty strings indicate the segment was omitted and should use defaults.
//
// Examples:
//
//	// Full specification
//	backend, keyType, algo, keyname, err := ParseKeyID("pkcs11:signing:ecdsa-p256:my-key")
//	// backend = "pkcs11", keyType = "signing", algo = "ecdsa-p256", keyname = "my-key"
//
//	// Shorthand (just keyname)
//	backend, keyType, algo, keyname, err := ParseKeyID("my-key")
//	// backend = "", keyType = "", algo = "", keyname = "my-key"
//
//	// Backend only
//	backend, keyType, algo, keyname, err := ParseKeyID("pkcs11:::my-key")
//	// backend = "pkcs11", keyType = "", algo = "", keyname = "my-key"
func ParseKeyID(keyID string) (backend, keyType, algo, keyname string, err error) {
	if keyID == "" {
		return "", "", "", "", &ErrValidation{Sentinel: ErrInvalidKeyIDFormat, Detail: "key ID cannot be empty"}
	}

	// Length check
	if len(keyID) > maxKeyIDLength {
		return "", "", "", "", ErrKeyIDTooLong
	}

	// Check for shorthand (no colons = just keyname)
	if !strings.Contains(keyID, ":") {
		keyname = strings.TrimSpace(keyID)
		if err := validateKeyName(keyname); err != nil {
			return "", "", "", "", err
		}
		return "", "", "", keyname, nil
	}

	// Split on colons - expect exactly 4 parts
	parts := strings.Split(keyID, ":")
	if len(parts) != 4 {
		return "", "", "", "", &ErrValidation{
			Sentinel: ErrInvalidKeyIDFormat,
			Detail:   "expected format backend:type:algo:keyname, got " + keyID,
		}
	}

	// Extract and normalize components (empty strings are valid for optional segments)
	backend = strings.ToLower(strings.TrimSpace(parts[0]))
	keyType = strings.ToLower(strings.TrimSpace(parts[1]))
	algo = strings.ToLower(strings.TrimSpace(parts[2]))
	keyname = strings.TrimSpace(parts[3])

	// Keyname is required
	if keyname == "" {
		return "", "", "", "", &ErrValidation{Sentinel: ErrInvalidKeyIDFormat, Detail: "keyname cannot be empty"}
	}

	// Validate non-empty components only
	if backend != "" {
		if err := validateBackend(backend); err != nil {
			return "", "", "", "", err
		}
	}
	if keyType != "" {
		if err := validateKeyType(keyType); err != nil {
			return "", "", "", "", err
		}
	}
	if algo != "" {
		if err := validateAlgorithm(algo); err != nil {
			return "", "", "", "", err
		}
	}
	if err := validateKeyName(keyname); err != nil {
		return "", "", "", "", err
	}

	return backend, keyType, algo, keyname, nil
}

// NewKeyID creates a new KeyID from components.
// It validates all components and returns a properly formatted extended KeyID.
// Empty strings are allowed for backend, keyType, and algo to indicate defaults.
//
// Example:
//
//	// Full specification
//	keyID, err := NewKeyID("pkcs11", "signing", "ecdsa-p256", "my-key")
//	// keyID = "pkcs11:signing:ecdsa-p256:my-key"
//
//	// With optional components
//	keyID, err := NewKeyID("pkcs11", "", "", "my-key")
//	// keyID = "pkcs11:::my-key"
func NewKeyID(backend, keyType, algo, keyname string) (KeyID, error) {
	// Normalize components
	backend = strings.ToLower(strings.TrimSpace(backend))
	keyType = strings.ToLower(strings.TrimSpace(keyType))
	algo = strings.ToLower(strings.TrimSpace(algo))
	keyname = strings.TrimSpace(keyname)

	// Validate keyname (required)
	if err := validateKeyName(keyname); err != nil {
		return "", err
	}

	// Validate non-empty optional components
	if backend != "" {
		if err := validateBackend(backend); err != nil {
			return "", err
		}
	}
	if keyType != "" {
		if err := validateKeyType(keyType); err != nil {
			return "", err
		}
	}
	if algo != "" {
		if err := validateAlgorithm(algo); err != nil {
			return "", err
		}
	}

	// Construct Key ID
	keyID := KeyID(fmt.Sprintf("%s:%s:%s:%s", backend, keyType, algo, keyname))

	// Length check
	if len(keyID) > maxKeyIDLength {
		return "", ErrKeyIDTooLong
	}

	return keyID, nil
}

// ValidateKeyID validates a Key ID format without retrieving the key.
// It checks:
//   - Format: backend:type:algo:keyname
//   - Backend type is recognized
//   - Key type is valid
//   - Algorithm is valid
//   - Keyname uses valid characters
//   - Length constraints
//
// This function does NOT check if the key exists in the backend.
//
// Example:
//
//	err := ValidateKeyID("software:signing:rsa:valid-key") // nil
//	err := ValidateKeyID("invalid:key:format")              // error
func ValidateKeyID(keyID string) error {
	_, _, _, _, err := ParseKeyID(keyID)
	return err
}

// validateBackend checks if a backend type is supported.
func validateBackend(backend string) error {
	if !validBackends[backend] && !types.IsRegisteredBackendType(types.BackendType(backend)) {
		return &ErrValidation{Sentinel: ErrInvalidBackendType, Detail: backend}
	}
	return nil
}

// validateKeyType validates the key type component of a Key ID.
// Valid types: attestation, ca, encryption, endorsement, hmac, idevid, ldevid,
// secret, signing, storage, tls, tpm
func validateKeyType(keyType string) error {
	validTypes := []string{
		"attestation", "ca", "encryption", "endorsement",
		"hmac", "idevid", "ldevid", "secret",
		"signing", "storage", "tls", "tpm",
	}
	keyType = strings.ToLower(keyType)
	for _, valid := range validTypes {
		if keyType == valid {
			return nil
		}
	}
	return &ErrValidation{Sentinel: ErrInvalidKeyIDFormat, Detail: "invalid key type: " + keyType}
}

// validateAlgorithm validates the algorithm component of a Key ID.
// Valid algorithms include asymmetric (RSA, ECDSA, Ed25519, Ed448), symmetric (AES, ChaCha20),
// post-quantum (ML-DSA, ML-KEM), key exchange (X25519, X448), HMAC, and FROST algorithms.
//
// This is grammar validation only: whether algo is a spelling this package
// recognizes. Whether a FIPS-140 deployment may actually use the algorithm is
// the Go standard library's job (go-xkms #21): the crypto package a caller
// eventually reaches for it refuses on its own under GODEBUG=fips140=only or
// a FIPS-only build, so this function keeps no approved-algorithm list of
// its own.
func validateAlgorithm(algo string) error {
	validAlgos := []string{
		// Asymmetric algorithms
		"rsa",
		"ecdsa-p256", "ecdsa-p-256", "p256", "p-256",
		"ecdsa-p384", "ecdsa-p-384", "p384", "p-384",
		"ecdsa-p521", "ecdsa-p-521", "p521", "p-521",
		"ed25519",
		"ed448",
		// Key exchange algorithms
		"x25519", "x448",
		// Symmetric algorithms
		"aes128-gcm", "aes128",
		"aes192-gcm", "aes192",
		"aes256-gcm", "aes256",
		"chacha20-poly1305", "chacha20",
		"xchacha20-poly1305", "xchacha20",
		// Post-quantum signature algorithms (ML-DSA / Dilithium)
		"ml-dsa-44", "mldsa44",
		"ml-dsa-65", "mldsa65",
		"ml-dsa-87", "mldsa87",
		// Post-quantum key encapsulation algorithms (ML-KEM / Kyber)
		"ml-kem-512", "mlkem512",
		"ml-kem-768", "mlkem768",
		"ml-kem-1024", "mlkem1024",
		// HMAC algorithms
		"hmac-sha256", "hmac-sha384", "hmac-sha512",
		// FROST threshold signature algorithms (RFC 9591)
		"frost-ed25519", "frost-ed25519-sha512",
		"frost-ristretto255", "frost-ristretto255-sha512",
		"frost-ed448", "frost-ed448-shake256",
		"frost-p256", "frost-p256-sha256",
		"frost-secp256k1", "frost-secp256k1-sha256",
	}
	algo = strings.ToLower(algo)
	for _, valid := range validAlgos {
		if algo == valid {
			return nil
		}
	}
	return &ErrValidation{Sentinel: ErrInvalidKeyIDFormat, Detail: "invalid algorithm: " + algo}
}

// validateKeyName validates the keyname component of a Key ID.
// It ensures:
//   - Non-empty
//   - Length <= 255 characters
//   - Only alphanumeric, hyphens, underscores, and dots
//   - No path traversal characters (/, .., \)
func validateKeyName(keyname string) error {
	if keyname == "" {
		return &ErrValidation{Sentinel: ErrInvalidKeyName, Detail: "keyname cannot be empty"}
	}

	if len(keyname) > maxKeyNameLength {
		return &ErrValidation{
			Sentinel: ErrInvalidKeyName,
			Detail:   fmt.Sprintf("keyname too long (max %d characters)", maxKeyNameLength),
		}
	}

	// Check for path traversal
	if strings.Contains(keyname, "..") || strings.Contains(keyname, "/") || strings.Contains(keyname, "\\") {
		return &ErrValidation{Sentinel: ErrInvalidKeyName, Detail: "keyname cannot contain path traversal characters"}
	}

	// Check character whitelist
	if !keynameRegex.MatchString(keyname) {
		return &ErrValidation{
			Sentinel: ErrInvalidKeyName,
			Detail:   "keyname must contain only alphanumeric, hyphens, underscores, and dots",
		}
	}

	return nil
}

// keyIDToBackendType converts a backend string from a Key ID to a BackendType.
// This is used internally to map Key IDs to types.BackendType.
func keyIDToBackendType(backendStr string) (types.BackendType, error) {
	// Normalize to lowercase
	backendStr = strings.ToLower(backendStr)

	// Map Key ID backend names to BackendType constants
	switch backendStr {
	case "software", "sw":
		return types.BackendTypeSoftware, nil
	case "pkcs11":
		return types.BackendTypePKCS11, nil
	case "tpm2":
		return types.BackendTypeTPM2, nil
	case "awskms":
		return types.BackendTypeAWSKMS, nil
	case "gcpkms":
		return types.BackendTypeGCPKMS, nil
	case "azurekv":
		return types.BackendTypeAzureKV, nil
	case "vault":
		return types.BackendTypeVault, nil
	case "quantum":
		return types.BackendTypeQuantum, nil
	case "frost":
		return types.BackendTypeFrost, nil
	case "avr":
		return types.BackendTypeAVR, nil
	default:
		if bt := types.BackendType(backendStr); types.IsRegisteredBackendType(bt) {
			return bt, nil
		}
		return "", &ErrValidation{Sentinel: ErrInvalidBackendType, Detail: backendStr}
	}
}

// backendTypeToKeyIDString converts a types.BackendType to the backend string used in Key IDs.
// This is the inverse of keyIDToBackendType.
func backendTypeToKeyIDString(bt types.BackendType) string {
	// BackendType string representation matches Key ID backend names directly
	return string(bt)
}

// keyTypeToEnum converts a string key type to types.KeyType.
func keyTypeToEnum(keyType string) (types.KeyType, error) {
	switch strings.ToLower(keyType) {
	case "attestation":
		return types.KeyTypeAttestation, nil
	case "ca":
		return types.KeyTypeCA, nil
	case "encryption":
		return types.KeyTypeEncryption, nil
	case "endorsement":
		return types.KeyTypeEndorsement, nil
	case "hmac":
		return types.KeyTypeHMAC, nil
	case "idevid":
		return types.KeyTypeIDevID, nil
	case "ldevid":
		return types.KeyTypeLDevID, nil
	case "secret":
		return types.KeyTypeSecret, nil
	case "signing":
		return types.KeyTypeSigning, nil
	case "storage":
		return types.KeyTypeStorage, nil
	case "tls":
		return types.KeyTypeTLS, nil
	case "tpm":
		return types.KeyTypeTPM, nil
	default:
		return 0, &ErrUnsupportedKeyType{KeyType: keyType}
	}
}

// algorithmToEnum converts a string algorithm to x509.PublicKeyAlgorithm or types.SymmetricAlgorithm.
// For asymmetric algorithms, it returns x509.PublicKeyAlgorithm.
// For symmetric algorithms, it returns types.SymmetricAlgorithm.
// The caller needs to check the type and handle appropriately.
func algorithmToEnum(algo string) (interface{}, error) {
	switch strings.ToLower(algo) {
	case "rsa":
		return x509.RSA, nil
	case "ecdsa", "ecdsa-p256", "ecdsa-p-256", "p256", "p-256",
		"ecdsa-p384", "ecdsa-p-384", "p384", "p-384",
		"ecdsa-p521", "ecdsa-p-521", "p521", "p-521":
		// Return ECDSA - curve will be extracted separately
		return x509.ECDSA, nil
	case "ed25519":
		return x509.Ed25519, nil
	case "ml-dsa-44", "mldsa44", "ml-dsa-65", "mldsa65", "ml-dsa-87", "mldsa87":
		// Return ML-DSA - parameter set will be extracted separately
		return x509.MLDSA, nil
	case "aes128-gcm", "aes128":
		return types.SymmetricAES128GCM, nil
	case "aes192-gcm", "aes192":
		return types.SymmetricAES192GCM, nil
	case "aes256-gcm", "aes256":
		return types.SymmetricAES256GCM, nil
	case "chacha20-poly1305", "chacha20":
		return types.SymmetricChaCha20Poly1305, nil
	case "xchacha20-poly1305", "xchacha20":
		return types.SymmetricXChaCha20Poly1305, nil
	default:
		return nil, &ErrUnsupportedAlgorithm{Algorithm: algo}
	}
}

// algorithmToQuantumAttributes maps an ML-DSA spelling to its parameter set.
func algorithmToQuantumAttributes(algo string) *types.QuantumAttributes {
	switch strings.ToLower(algo) {
	case "ml-dsa-44", "mldsa44":
		return &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA44}
	case "ml-dsa-65", "mldsa65":
		return &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA65}
	case "ml-dsa-87", "mldsa87":
		return &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA87}
	default:
		return nil
	}
}

// extractECDSACurve extracts the ECDSA curve from an algorithm string.
// Returns the curve name (e.g., "P-256", "P-384", "P-521").
func extractECDSACurve(algo string) (string, error) {
	algo = strings.ToLower(algo)
	switch {
	case strings.Contains(algo, "p256") || strings.Contains(algo, "p-256"):
		return "P-256", nil
	case strings.Contains(algo, "p384") || strings.Contains(algo, "p-384"):
		return "P-384", nil
	case strings.Contains(algo, "p521") || strings.Contains(algo, "p-521"):
		return "P-521", nil
	default:
		return "", &ErrUnsupportedECDSACurve{Algorithm: algo}
	}
}

// backendTypeToStoreType converts a BackendType to StoreType.
func backendTypeToStoreType(bt types.BackendType) types.StoreType {
	switch bt {
	case types.BackendTypeSoftware, types.BackendTypeSymmetric:
		return types.StoreSoftware
	case types.BackendTypePKCS11:
		return types.StorePKCS11
	case types.BackendTypeTPM2:
		return types.StoreTPM2
	case types.BackendTypeAWSKMS:
		return types.StoreAWSKMS
	case types.BackendTypeGCPKMS:
		return types.StoreGCPKMS
	case types.BackendTypeAzureKV:
		return types.StoreAzureKV
	case types.BackendTypeVault:
		return types.StoreVault
	case types.BackendTypeQuantum:
		return types.StoreQuantum
	case types.BackendTypeFrost:
		return types.StoreFrost
	case types.BackendTypePhone:
		return types.StorePhone
	case types.BackendTypeAVR:
		return types.StoreAVR
	default:
		// A registered external backend's keys carry its own name as their
		// store type (types.RegisterBackendType).
		if types.IsRegisteredBackendType(bt) {
			return types.StoreType(bt)
		}
		return types.StoreSoftware
	}
}

// algorithmToECCAttributes converts an ECDSA algorithm string to ECCAttributes.
// Returns ECCAttributes with the appropriate curve (defaults to P-256).
func algorithmToECCAttributes(algo string) *types.ECCAttributes {
	algo = strings.ToLower(algo)
	switch {
	case strings.Contains(algo, "p384") || strings.Contains(algo, "p-384"):
		return &types.ECCAttributes{Curve: elliptic.P384()}
	case strings.Contains(algo, "p521") || strings.Contains(algo, "p-521"):
		return &types.ECCAttributes{Curve: elliptic.P521()}
	default:
		// Default to P-256 for "ecdsa" or "ecdsa-p256" or "p256"
		return &types.ECCAttributes{Curve: elliptic.P256()}
	}
}

// algorithmToRSAAttributes returns RSAAttributes with default key size for RSA algorithms.
// The default key size is 2048 bits, which provides adequate security for most use cases.
func algorithmToRSAAttributes() *types.RSAAttributes {
	return &types.RSAAttributes{KeySize: 2048}
}

// ParseKeyIDToAttributes parses a Key ID string and returns KeyAttributes.
// This is a convenience function that combines ParseKeyID with attribute conversion.
//
// The Key ID format is: backend:type:algo:keyname
// All segments except keyname are optional:
//   - "my-key" - shorthand for just keyname (uses defaults)
//   - ":::my-key" - explicit form of above
//   - "pkcs11:::my-key" - specify backend only
//   - "pkcs11:signing:ecdsa-p256:my-key" - full specification
//
// Returns KeyAttributes populated with the parsed values. Empty segments
// result in zero values in the attributes. When the backend segment is
// present, both StoreType and Backend are set from it -- Backend is what
// BackendFor resolves the registry lookup by (go-xkms#312) -- so a Key ID
// string addresses the same backend a caller who names it directly through
// Backend would reach.
func ParseKeyIDToAttributes(keyID string) (*types.KeyAttributes, error) {
	backend, keyType, algo, keyname, err := ParseKeyID(keyID)
	if err != nil {
		return nil, err
	}

	attrs := &types.KeyAttributes{
		CN: keyname,
	}

	// Set StoreType and Backend if a backend segment was specified. The Key
	// ID format only ever names a store-type keyword (e.g. "pkcs11"), never
	// a backend's registered instance name (e.g. "token-a" for a second
	// PKCS#11 token) -- there is no room in the format for one -- so Backend
	// is set to that same keyword, matching what the registry looks the
	// backend up under for every backend registered under its store-type
	// keyword, which is every backend a Key ID string can address at all.
	if backend != "" {
		bt, err := keyIDToBackendType(backend)
		if err != nil {
			return nil, err
		}
		attrs.StoreType = backendTypeToStoreType(bt)
		attrs.Backend = string(attrs.StoreType)
	}

	// Set KeyType if type was specified
	if keyType != "" {
		kt, err := keyTypeToEnum(keyType)
		if err != nil {
			return nil, err
		}
		attrs.KeyType = kt
	}

	// Set algorithm if specified
	if algo != "" {
		algoEnum, err := algorithmToEnum(algo)
		if err != nil {
			return nil, err
		}

		switch a := algoEnum.(type) {
		case x509.PublicKeyAlgorithm:
			attrs.KeyAlgorithm = a
			// Set algorithm-specific attributes
			switch a {
			case x509.ECDSA:
				attrs.ECCAttributes = algorithmToECCAttributes(algo)
			case x509.RSA:
				attrs.RSAAttributes = algorithmToRSAAttributes()
			case x509.MLDSA:
				attrs.QuantumAttributes = algorithmToQuantumAttributes(algo)
			}
		case types.SymmetricAlgorithm:
			attrs.SymmetricAlgorithm = a
		}
	}

	return attrs, nil
}
