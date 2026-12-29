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

package rest

import (
	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// HealthResponse represents the health check response.
type HealthResponse struct {
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
}

// BackendInfo represents information about a backend.
type BackendInfo struct {
	ID             string             `json:"id"`
	Type           string             `json:"type"`
	HardwareBacked bool               `json:"hardware_backed"`
	Capabilities   types.Capabilities `json:"capabilities"`
}

// ListBackendsResponse represents the response for listing backends.
type ListBackendsResponse struct {
	Backends   []BackendInfo          `json:"backends"`
	Pagination transport.PageResponse `json:"pagination"`
}

// GenerateKeyRequest represents a key generation request.
type GenerateKeyRequest struct {
	KeyID      string `json:"key_id"`
	Backend    string `json:"backend,omitempty"` // Required
	KeyType    string `json:"key_type"`          // "rsa", "ecdsa", "ed25519", "symmetric"
	KeySize    int    `json:"key_size,omitempty"`
	Curve      string `json:"curve,omitempty"`
	Hash       string `json:"hash,omitempty"`
	Algorithm  string `json:"algorithm,omitempty"` // "aes-128-gcm", "aes-192-gcm", "aes-256-gcm"
	Exportable bool   `json:"exportable,omitempty"`
	Sensitive  bool   `json:"sensitive,omitempty"` // CKA_SENSITIVE: plaintext is never released
	// Partition names the sub-namespace the key is stored in, as it does on
	// every other transport; part of the key's identity.
	Partition string `json:"partition,omitempty"`
	// TPMPolicy names the TPM policy a TPM2 key is bound to; empty is the
	// built-in "platform" policy.
	TPMPolicy string `json:"tpm_policy,omitempty"`
}

// GenerateKeyResponse represents the response for key generation.
type GenerateKeyResponse struct {
	KeyID        string `json:"key_id"`
	KeyType      string `json:"key_type"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	Message      string `json:"message,omitempty"`
}

// KeyInfo represents information about a key.
type KeyInfo struct {
	KeyID        string `json:"key_id"`
	KeyType      string `json:"key_type"`
	Algorithm    string `json:"algorithm"`
	Backend      string `json:"backend"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	// KeyVersion is the key's current version, the one sign and encrypt use.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// ListKeysResponse represents the response for listing keys.
type ListKeysResponse struct {
	Keys       []KeyInfo              `json:"keys"`
	Pagination transport.PageResponse `json:"pagination"`
}

// GetKeyResponse represents the response for getting a key.
type GetKeyResponse struct {
	KeyInfo
}

// SignRequest represents a signing request.
type SignRequest struct {
	Backend string `json:"backend,omitempty"` // Required; the backend query parameter wins over it
	Data    []byte `json:"data"`
	Hash    string `json:"hash,omitempty"`
	// Padding selects the RSA signature scheme: "" or "pkcs1v15" (default), or "pss".
	Padding string `json:"padding,omitempty"`
	// SaltLength is the RSA-PSS salt length in bytes; 0 selects the largest
	// salt the modulus allows. Ignored unless Padding is "pss".
	SaltLength int `json:"salt_length,omitempty"`
	// DataIsDigest states that Data is already the digest and must not be
	// hashed again, while Hash still names which digest produced it. Required
	// for RSASSA-PSS over a caller-supplied digest.
	DataIsDigest bool `json:"data_is_digest,omitempty"`
	// KeyStore, when set, is the store type the caller requires of the
	// backend holding the key; the service refuses to sign otherwise.
	KeyStore string `json:"key_store,omitempty"`
	// KeyVersion and SignatureAlgorithm, when set, name the key version and
	// signing scheme the caller checked (transport.SignRequest): the service
	// refuses to sign with any other, before it signs.
	KeyVersion         uint32 `json:"key_version,omitempty"`
	SignatureAlgorithm string `json:"signature_algorithm,omitempty"`
}

// SignResponse represents the response for a signing operation.
type SignResponse struct {
	Signature []byte `json:"signature"`
	Algorithm string `json:"algorithm,omitempty"`
	// KeyVersion is the key version that produced the signature.
	KeyVersion uint32 `json:"key_version,omitempty"`
	// Hash is the digest function an RSA or ECDSA signature covers, the
	// one Verify needs (transport.SignResponse.Hash).
	Hash string `json:"hash,omitempty"`
}

// VerifyRequest represents a verification request.
type VerifyRequest struct {
	Backend   string `json:"backend,omitempty"` // Required; the backend query parameter wins over it
	Data      []byte `json:"data"`
	Signature []byte `json:"signature"`
	Hash      string `json:"hash,omitempty"`
	// Padding selects the RSA signature scheme: "" or "pkcs1v15" (default), or "pss".
	Padding string `json:"padding,omitempty"`
	// SaltLength is the RSA-PSS salt length in bytes the signature is expected
	// to use; 0 auto-detects. Ignored unless Padding is "pss".
	SaltLength int `json:"salt_length,omitempty"`
	// DataIsDigest states that Data is already the digest and must not be
	// hashed again. See SignRequest.DataIsDigest.
	DataIsDigest bool `json:"data_is_digest,omitempty"`
	// KeyVersion optionally names the key version to verify with; zero tries
	// every enabled version, newest first.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// VerifyResponse represents the response for a verification operation.
type VerifyResponse struct {
	Valid   bool   `json:"valid"`
	Message string `json:"message,omitempty"`
	// KeyVersion is the key version the signature verified under.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// DeleteKeyResponse represents the response for key deletion.
type DeleteKeyResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

// ErrorResponse represents an error response.
type ErrorResponse struct {
	Error   string `json:"error"`
	Message string `json:"message,omitempty"`
	Code    int    `json:"code,omitempty"`
	// Reason is a machine-readable cause, such as
	// appraisal.EvidenceRefusedCode for a refused device evidence.
	Reason string `json:"reason,omitempty"`
}

// SuccessResponse represents a generic success response.
type SuccessResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message,omitempty"`
}

// RotateKeyResponse represents the response for key rotation.
type RotateKeyResponse struct {
	Success      bool   `json:"success"`
	KeyID        string `json:"key_id"`
	KeyType      string `json:"key_type"`
	PublicKeyPEM string `json:"public_key_pem,omitempty"`
	Message      string `json:"message,omitempty"`
	// KeyVersion is the version the rotation created, now current.
	KeyVersion uint32 `json:"key_version,omitempty"`
	// CertificateReissueRequired reports that the key has a certificate,
	// which still certifies the previous version.
	CertificateReissueRequired bool `json:"certificate_reissue_required,omitempty"`
}

// EncryptRequest represents an encryption request (symmetric encryption).
type EncryptRequest struct {
	Backend        string `json:"backend,omitempty"` // Required; the backend query parameter wins over it
	Plaintext      []byte `json:"plaintext"`
	AdditionalData []byte `json:"additional_data,omitempty"` // Optional AAD for GCM mode
	// Nonce optionally supplies the IV/nonce. When empty the backend generates
	// one and returns it in EncryptResponse.Nonce. Only meaningful for the
	// default AEAD mode; AES-CBC uses IV instead.
	Nonce []byte `json:"nonce,omitempty"`
	// Mode selects the cipher mode of operation: "" (default AEAD, AES-GCM or
	// ChaCha20-Poly1305), "cbc" (unpadded AES-CBC; Plaintext must already be a
	// whole number of AES blocks), or "cbc-pad" (AES-CBC with PKCS#7 padding).
	Mode string `json:"mode,omitempty"`
	// IV supplies the AES-CBC initialization vector, exactly 16 bytes. Ignored
	// for the default AEAD mode. If empty with a CBC Mode, a random IV is
	// generated and returned in EncryptResponse.IV.
	IV []byte `json:"iv,omitempty"`
	// TagSize is the AEAD authentication tag length in bytes; 0 selects the
	// cipher's full-length tag. AES-GCM admits 12-16 bytes per NIST
	// SP 800-38D section 5.2.1.2.
	TagSize int `json:"tag_size,omitempty"`
}

// EncryptResponse represents the response for an encryption operation.
type EncryptResponse struct {
	Ciphertext []byte `json:"ciphertext"`
	Nonce      []byte `json:"nonce"`
	Tag        []byte `json:"tag"`
	// IV is the AES-CBC initialization vector used for encryption. Populated
	// only when the request's Mode was "cbc" or "cbc-pad".
	IV []byte `json:"iv,omitempty"`
	// GCMNonceMode mirrors transport.EncryptResponse.GCMNonceMode: "" for a
	// caller- or RNG-supplied nonce, "random" when GODEBUG=fips140=only
	// forced this encryption through cipher.NewGCMWithRandomNonce (see
	// docs/fips/README.md "AEAD construction"). Echo it back unchanged on
	// the matching DecryptRequest; Decrypt cannot infer it from the
	// ciphertext bytes alone.
	GCMNonceMode string `json:"gcm_nonce_mode,omitempty"`
	// KeyVersion is the key version that produced the ciphertext.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// DecryptRequest represents a decryption request.
type DecryptRequest struct {
	Backend        string `json:"backend,omitempty"` // Required; the backend query parameter wins over it
	Ciphertext     []byte `json:"ciphertext"`
	AdditionalData []byte `json:"additional_data,omitempty"` // Optional AAD for symmetric decryption
	Nonce          []byte `json:"nonce,omitempty"`           // Required for symmetric decryption
	Tag            []byte `json:"tag,omitempty"`             // Required for symmetric decryption (GCM)
	// GCMNonceMode is the value the matching EncryptResponse.GCMNonceMode
	// reported; see its doc comment. Required, unchanged, to decrypt an
	// AES-GCM ciphertext produced under GODEBUG=fips140=only.
	GCMNonceMode string `json:"gcm_nonce_mode,omitempty"`
	// Mode selects the cipher mode of operation. See EncryptRequest.Mode;
	// must match the Mode used to produce Ciphertext.
	Mode string `json:"mode,omitempty"`
	// IV is the AES-CBC initialization vector used at encryption time,
	// exactly 16 bytes. Required when Mode is "cbc" or "cbc-pad".
	IV []byte `json:"iv,omitempty"`
	// TagSize is the AEAD authentication tag length in bytes that Tag
	// carries; 0 selects the cipher's full-length tag. It must equal the
	// TagSize used to encrypt.
	TagSize int `json:"tag_size,omitempty"`
	// Padding selects the RSA decryption scheme for an asymmetric key:
	// "" or "pkcs1v15" (default), or "oaep". The handler used to force
	// OAEP-SHA-256 unconditionally, so a PKCS#1 v1.5 ciphertext -- which is
	// what this API's own asymmetric Encrypt produces -- could not be
	// decrypted here at all, and an OAEP ciphertext under any other digest
	// failed with an error that read like corruption.
	Padding string `json:"padding,omitempty"`
	// Hash names the OAEP digest (e.g. "SHA-256"). Ignored unless Padding is
	// "oaep"; empty selects SHA-256, which is what the encrypt half of this
	// service produces for an unnamed digest.
	Hash string `json:"hash,omitempty"`
	// Label is the optional OAEP label. Ignored unless Padding is "oaep".
	Label []byte `json:"label,omitempty"`
	// KeyVersion optionally names the key version to decrypt with; see
	// transport.DecryptRequest.KeyVersion for how zero chooses one.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// DecryptResponse represents the response for a decryption operation.
type DecryptResponse struct {
	Plaintext []byte `json:"plaintext"`
	// KeyVersion is the key version that decrypted the ciphertext.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// EncryptAsymRequest represents an asymmetric encryption request (RSA-OAEP).
type EncryptAsymRequest struct {
	Backend   string `json:"backend,omitempty"` // Required; the backend query parameter wins over it
	Plaintext []byte `json:"plaintext"`
	Hash      string `json:"hash,omitempty"` // Hash algorithm for OAEP (e.g., "sha256")
	// Label is the optional OAEP label, RFC 8017's encoding parameter L. It
	// must match the label the matching decrypt carries; dropping it here made
	// every REST encryption run under the empty label while the decrypt sent
	// the caller's, so the round trip could not close.
	Label []byte `json:"label,omitempty"`
}

// EncryptAsymResponse represents the response for an asymmetric encryption operation.
type EncryptAsymResponse struct {
	Ciphertext []byte `json:"ciphertext"`
	// KeyVersion is the key version whose public key encrypted.
	KeyVersion uint32 `json:"key_version,omitempty"`
}

// SaveCertRequest represents a request to save a certificate.
type SaveCertRequest struct {
	Backend        string `json:"backend,omitempty"` // Not read: the required backend query parameter names the backend
	CertificatePEM string `json:"certificate_pem"`
}

// GetCertResponse represents the response for getting a certificate.
type GetCertResponse struct {
	KeyID          string `json:"key_id"`
	CertificatePEM string `json:"certificate_pem"`
}

// CertificateInfo represents information about a stored certificate.
type CertificateInfo struct {
	KeyID          string `json:"key_id"`
	Subject        string `json:"subject,omitempty"`
	Issuer         string `json:"issuer,omitempty"`
	NotBefore      string `json:"not_before,omitempty"`
	NotAfter       string `json:"not_after,omitempty"`
	SerialNumber   string `json:"serial_number,omitempty"`
	CertificatePEM string `json:"certificate_pem,omitempty"`
}

// ListCertsResponse represents the response for listing certificates.
type ListCertsResponse struct {
	Certificates []CertificateInfo      `json:"certificates"`
	Pagination   transport.PageResponse `json:"pagination"`
}

// CertExistsResponse represents the response for checking certificate existence.
type CertExistsResponse struct {
	Exists bool `json:"exists"`
}

// The certificate chain bodies are defined in the leaf package wire, so the
// REST and QUIC client transports send and decode the fields the server reads.
type (
	SaveCertChainRequest = wire.SaveCertChainRequest
	GetCertChainResponse = wire.GetCertChainResponse
)

// The BYOK ceremony's request and response bodies are defined in the leaf
// package wire, so the REST and QUIC client transports can build them by name
// without importing this server package; they are the same types here.
type (
	GetImportParametersRequest  = wire.GetImportParametersRequest
	GetImportParametersResponse = wire.GetImportParametersResponse
	WrapKeyRequest              = wire.WrapKeyRequest
	WrapKeyResponse             = wire.WrapKeyResponse
	UnwrapKeyRequest            = wire.UnwrapKeyRequest
	UnwrapKeyResponse           = wire.UnwrapKeyResponse
	ImportKeyRequest            = wire.ImportKeyRequest
	ImportKeyResponse           = wire.ImportKeyResponse
)

// ExportKeyRequest represents a request to export a key.
type ExportKeyRequest struct {
	Backend   string `json:"backend,omitempty"` // Not read: the required backend query parameter names the backend
	Algorithm string `json:"algorithm"`         // Wrapping algorithm for export
}

// CopyKeyRequest represents a request to copy a key from one backend to another.
//
// It names the source key, the destination, and the wrapping algorithm, and
// nothing about the key itself: the copy takes its algorithm, size, curve,
// hash and partition from the source key (XKMSService.CopyKey).
type CopyKeyRequest struct {
	SourceBackend string `json:"source_backend"` // Source backend name
	SourceKeyID   string `json:"source_key_id"`
	DestBackend   string `json:"dest_backend"` // Destination backend name
	DestKeyID     string `json:"dest_key_id"`
	Algorithm     string `json:"algorithm"` // Wrapping algorithm
}

// CopyKeyResponse represents the response for copying a key.
type CopyKeyResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// ExportKeyResponse represents the response for exporting a key.
type ExportKeyResponse struct {
	KeyID       string `json:"key_id"`
	WrappedKey  []byte `json:"wrapped_key"`
	Algorithm   string `json:"algorithm"`
	ImportToken []byte `json:"import_token,omitempty"`
	// Metadata is the exporting backend's description of the wrapped
	// material; it travels with the blob to ImportKey.
	Metadata map[string]string `json:"metadata,omitempty"`
}

// SealRequest represents a request to seal data.
// Sealing encrypts data using a backend's sealing mechanism, which may include
// hardware-backed protection (TPM, HSM) or policy-based access control.
type SealRequest struct {
	Backend string `json:"backend"`          // Backend to use for sealing
	KeyID   string `json:"key_id,omitempty"` // Optional key ID for sealing key
	Data    []byte `json:"data"`             // Data to seal (base64 encoded in JSON)
	AAD     []byte `json:"aad,omitempty"`    // Additional Authenticated Data (base64 encoded)
	// Password is the TPM2 sealed object's authorization value. With a TPM
	// policy it counts only inside the policy; without one it is the
	// object's only protection.
	Password types.SecretBytes `json:"password,omitempty"`
	// TPMPolicy names the TPM policy a TPM2 sealed object is bound to:
	// "platform", a named policy of the tenant's scope, or empty for none. A
	// TPM2 seal needs a policy, a password or both.
	TPMPolicy string `json:"tpm_policy,omitempty"`
}

// SealResponse represents the response from a seal operation.
type SealResponse struct {
	Backend    string            `json:"backend"`               // Backend that performed the sealing
	Ciphertext []byte            `json:"ciphertext"`            // Encrypted data (base64 encoded)
	Nonce      []byte            `json:"nonce,omitempty"`       // Nonce/IV if applicable (base64 encoded)
	Tag        []byte            `json:"tag,omitempty"`         // Authentication tag if applicable (base64 encoded)
	Metadata   map[string][]byte `json:"metadata,omitempty"`    // Backend-specific metadata
	TPMPublic  []byte            `json:"tpm_public,omitempty"`  // TPM2 sealed object's public area
	TPMPrivate []byte            `json:"tpm_private,omitempty"` // TPM2 sealed object's private area
	WrappedDEK []byte            `json:"wrapped_dek,omitempty"` // Envelope-sealing backend's wrapped key
	KeyID      string            `json:"key_id,omitempty"`      // Key or TPM2 sealed object that sealed
	KeyVersion uint32            `json:"key_version,omitempty"` // Sealing key version; pass it back on unseal
}

// UnsealRequest represents a request to unseal data.
// The sealed data must have been created by the same backend type.
type UnsealRequest struct {
	Backend    string            `json:"backend"`               // Backend to use for unsealing
	KeyID      string            `json:"key_id,omitempty"`      // Optional key ID for unsealing key
	Ciphertext []byte            `json:"ciphertext"`            // Encrypted data (base64 encoded)
	Nonce      []byte            `json:"nonce,omitempty"`       // Nonce/IV if applicable (base64 encoded)
	Tag        []byte            `json:"tag,omitempty"`         // Authentication tag if applicable (base64 encoded)
	AAD        []byte            `json:"aad,omitempty"`         // Additional Authenticated Data (base64 encoded)
	Metadata   map[string][]byte `json:"metadata,omitempty"`    // Backend-specific metadata from seal response
	TPMPublic  []byte            `json:"tpm_public,omitempty"`  // TPM2 sealed object's public area
	TPMPrivate []byte            `json:"tpm_private,omitempty"` // TPM2 sealed object's private area
	WrappedDEK []byte            `json:"wrapped_dek,omitempty"` // Envelope-sealing backend's wrapped key
	Password   types.SecretBytes `json:"password,omitempty"`    // Sealed object's authorization value (TPM2)
	KeyVersion uint32            `json:"key_version,omitempty"` // Sealing key version the seal response reported
}

// UnsealResponse represents the response from an unseal operation.
type UnsealResponse struct {
	Plaintext []byte `json:"plaintext"` // Decrypted data (base64 encoded)
}

// CanSealResponse represents the response for checking sealing capability.
type CanSealResponse struct {
	CanSeal bool   `json:"can_seal"`          // Whether the backend supports sealing
	Backend string `json:"backend,omitempty"` // Backend that was checked
}
