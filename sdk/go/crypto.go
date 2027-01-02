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
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/jeremyhahn/go-enclave"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aesgcm"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/rand"
	"github.com/jeremyhahn/go-xkms/pkg/signing"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/grpc"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/mcp"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/quic"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/rest"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport/unix"
)

// Shamir secret sharing types and functions re-exported via go-qrdb/sdk/go.
// These allow SDK consumers to split and reconstruct secrets without importing
// the internal shamir package directly.
type (
	// ShamirProtectedShare is a single share in a Shamir secret sharing
	// scheme, its value held in protected memory.
	ShamirProtectedShare = qrdbsdk.ShamirProtectedShare
)

// Shamir secret sharing functions.
var (
	// ShamirVerifyShare checks if a share is valid and consistent with other shares.
	ShamirVerifyShare = qrdbsdk.ShamirVerifyShare
)

// Signing types re-exported from pkg/signing.
type (
	// SignerOpts extends crypto.SignerOpts with additional options for
	// flexible signing operations including blob-based signing and RSA-PSS.
	SignerOpts = signing.SignerOpts

	// KeyVersionLister is the ListKeyVersions verb a key set reads through;
	// every transport client serves it.
	KeyVersionLister = signing.KeyVersionLister

	// PublicKeySet is the public-key set of a named key: every enabled
	// version, oldest first.
	PublicKeySet = signing.PublicKeySet

	// PublishedKey is one enabled version of a key: its "<key>/<version>"
	// identifier, public key and JOSE algorithm.
	PublishedKey = signing.PublishedKey

	// JWKS is a JSON Web Key Set (RFC 7517 Section 5).
	JWKS = signing.JWKS

	// KeyVersionError names the key version whose public key could not be
	// published.
	KeyVersionError = signing.KeyVersionError
)

// Signing constructor functions.
var (
	// NewSignerOpts creates a new SignerOpts with the specified hash function.
	NewSignerOpts = signing.NewSignerOpts

	// VerifySignature checks an RSA PKCS#1 v1.5 signature over a SHA-256,
	// SHA-384 or SHA-512 digest. Any other key type or hash is refused with
	// a typed error. The check runs through types.SimpleVerifier.
	VerifySignature = signing.Verify

	// KeySet returns the public-key set of a named key in a named backend:
	// every enabled version with its identifier ("<key>/<version>"), public
	// key and JOSE algorithm. A disabled version leaves the set, and a key
	// that is not enabled (revoked, for one) publishes none; an enabled
	// version without a readable public key is an error.
	KeySet = signing.KeySet
)

// Key set errors re-exported from pkg/signing.
var (
	// ErrKeySetListerRequired is returned when KeySet is given no lister.
	ErrKeySetListerRequired = signing.ErrKeyVersionListerRequired

	// ErrKeySetKeyIDRequired is returned when KeySet is given no key name.
	ErrKeySetKeyIDRequired = signing.ErrKeyIDRequired

	// ErrKeySetBackendRequired is returned when KeySet is given no backend.
	ErrKeySetBackendRequired = signing.ErrBackendRequired

	// ErrKeySetKeyStatusMissing is returned for a version listing that does
	// not report the key's own status.
	ErrKeySetKeyStatusMissing = signing.ErrKeyStatusMissing

	// ErrKeySetPublicKeyMissing is returned for an enabled version that has
	// no public key.
	ErrKeySetPublicKeyMissing = signing.ErrPublicKeyMissing

	// ErrKeySetPublicKeyUnreadable is returned for an enabled version whose
	// public key does not parse.
	ErrKeySetPublicKeyUnreadable = signing.ErrPublicKeyUnreadable

	// ErrKeySetAlgorithmUnsupported is returned for a key whose public key
	// maps to no JOSE signature algorithm.
	ErrKeySetAlgorithmUnsupported = signing.ErrKeyAlgorithmUnsupported
)

// Signature verification errors re-exported from pkg/signing.
var (
	// ErrSigningPublicKeyRequired is returned when no public key is given.
	ErrSigningPublicKeyRequired = signing.ErrPublicKeyRequired

	// ErrSigningSignatureRequired is returned when the signature is empty.
	ErrSigningSignatureRequired = signing.ErrSignatureRequired

	// ErrSigningUnsupportedKeyType is returned for a public key that is not RSA.
	ErrSigningUnsupportedKeyType = signing.ErrUnsupportedKeyType

	// ErrSigningInvalidHashFunction is returned for a hash other than
	// SHA-256, SHA-384 or SHA-512.
	ErrSigningInvalidHashFunction = signing.ErrInvalidHashFunction

	// ErrSigningVerificationFailed is returned when the signature does not
	// verify against the public key and digest.
	ErrSigningVerificationFailed = signing.ErrVerificationFailed
)

// Crypto adapter error types.
type (
	// ErrSignerKeyFetch is returned when the signer fails to fetch the public key.
	ErrSignerKeyFetch struct {
		KeyID   string
		Backend string
		Err     error
	}

	// ErrSignerParsePEM is returned when the public key PEM cannot be parsed.
	ErrSignerParsePEM struct {
		KeyID string
		Err   error
	}

	// ErrSignerSign is returned when a signing operation fails.
	ErrSignerSign struct {
		KeyID string
		Err   error
	}

	// ErrDecrypterKeyFetch is returned when the decrypter fails to fetch the public key.
	ErrDecrypterKeyFetch struct {
		KeyID   string
		Backend string
		Err     error
	}

	// ErrDecrypterParsePEM is returned when the public key PEM cannot be parsed.
	ErrDecrypterParsePEM struct {
		KeyID string
		Err   error
	}

	// ErrDecrypterDecrypt is returned when a decryption operation fails.
	ErrDecrypterDecrypt struct {
		KeyID string
		Err   error
	}
)

func (e *ErrSignerKeyFetch) Error() string {
	return "xkms signer: failed to fetch key " + e.KeyID + " from backend " + e.Backend + ": " + e.Err.Error()
}

func (e *ErrSignerKeyFetch) Unwrap() error { return e.Err }

func (e *ErrSignerParsePEM) Error() string {
	return "xkms signer: failed to parse public key PEM for key " + e.KeyID + ": " + e.Err.Error()
}

func (e *ErrSignerParsePEM) Unwrap() error { return e.Err }

func (e *ErrSignerSign) Error() string {
	return "xkms signer: signing failed for key " + e.KeyID + ": " + e.Err.Error()
}

func (e *ErrSignerSign) Unwrap() error { return e.Err }

func (e *ErrDecrypterKeyFetch) Error() string {
	return "xkms decrypter: failed to fetch key " + e.KeyID + " from backend " + e.Backend + ": " + e.Err.Error()
}

func (e *ErrDecrypterKeyFetch) Unwrap() error { return e.Err }

func (e *ErrDecrypterParsePEM) Error() string {
	return "xkms decrypter: failed to parse public key PEM for key " + e.KeyID + ": " + e.Err.Error()
}

func (e *ErrDecrypterParsePEM) Unwrap() error { return e.Err }

func (e *ErrDecrypterDecrypt) Error() string {
	return "xkms decrypter: decryption failed for key " + e.KeyID + ": " + e.Err.Error()
}

func (e *ErrDecrypterDecrypt) Unwrap() error { return e.Err }

// hashToString maps crypto.Hash values to the string representation
// expected by the XKMS transport layer.
var hashToString = map[crypto.Hash]string{
	crypto.SHA256:     "SHA-256",
	crypto.SHA384:     "SHA-384",
	crypto.SHA512:     "SHA-512",
	crypto.SHA1:       "SHA-1",
	crypto.SHA512_256: "SHA-512/256",
}

// XKMSSigner wraps an XKMS SDK client key into the crypto.Signer interface.
// This allows XKMS-managed keys to be used with standard Go TLS and x509
// packages, enabling hardware-backed keys (TPM, HSM, cloud KMS) to participate
// in TLS handshakes and certificate signing operations transparently.
type XKMSSigner struct {
	client    Client
	backend   string
	keyID     string
	publicKey crypto.PublicKey
	// keyStore is the store type the server reports for the backend that
	// holds the key (GetBackend), or StoreUnknown when it could not be read.
	keyStore types.StoreType
}

// Compile-time assertion that XKMSSigner implements crypto.Signer.
var _ crypto.Signer = (*XKMSSigner)(nil)

// NewXKMSSigner creates a crypto.Signer backed by an XKMS SDK client key.
// It fetches the public key from the specified backend and key ID, parsing
// the PEM-encoded public key from the server response.
func NewXKMSSigner(client Client, backend, keyID string) (*XKMSSigner, error) {
	pub, err := fetchPublicKey(client, backend, keyID)
	if err != nil {
		return nil, &ErrSignerKeyFetch{KeyID: keyID, Backend: backend, Err: err}
	}
	return &XKMSSigner{
		client:    client,
		backend:   backend,
		keyID:     keyID,
		publicKey: pub,
		keyStore:  fetchKeyStore(client, backend),
	}, nil
}

// fetchKeyStore returns the store type the server reports for backend, or
// StoreUnknown when the server does not report it: the signer still signs,
// but KeyStore then names no KMS, so an ImageSigner refuses it.
func fetchKeyStore(client Client, backend string) types.StoreType {
	info, err := client.GetBackend(context.Background(), backend)
	if err != nil || info == nil || info.Type == "" {
		return types.StoreUnknown
	}
	return types.StoreType(info.Type)
}

// Public returns the public key associated with the XKMS-managed private key.
func (s *XKMSSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// KeyStore returns the store type the server reports for the backend that
// holds the key, so an ImageSigner (ImageKMSSigner) signs with an XKMS key
// held by a TPM, PKCS#11 or cloud KMS backend and refuses one held by the
// software backend.
func (s *XKMSSigner) KeyStore() types.StoreType {
	return s.keyStore
}

// KMSKey returns the proof of the store that holds the key, with this
// signer as the one that signs (image.KMSSigner). The store is the server's
// statement only when the client is one of the SDK's own network
// transports, which reach an xkms server that refuses a Sign whose KeyStore
// no longer matches the backend, or the embedded transport over go-xkms's
// own service. Any other client (a caller-written Client, a wrapper around a
// transport, or the embedded transport over a caller-supplied servicer) could report any store while signing with an
// in-memory key, so its key names StoreUnknown and an image signer refuses
// it.
func (s *XKMSSigner) KMSKey() kmsprovenance.Key {
	store := types.StoreUnknown
	if serverTransport(s.client) {
		store = s.keyStore
	}
	return kmsprovenance.New(store, s)
}

// serverTransport reports whether client is exactly one of the SDK's
// network transports to an xkms server, or the embedded transport over
// go-xkms's own service. The match is on the concrete type, so a caller type
// that embeds a transport and overrides GetBackend or Sign does not match,
// and neither does the embedded transport over a caller-supplied servicer.
// A test in this package may replace it.
var serverTransport = func(client Client) bool {
	switch c := client.(type) {
	case *grpc.Transport, *rest.Transport, *unix.Transport, *quic.Transport, *mcp.Transport:
		return true
	case *embedded.Transport:
		_, ok := c.Service().(*pkgxkms.XKMSService)
		return ok
	}
	return false
}

// Sign signs the digest with the XKMS-managed key. The rand parameter is
// ignored because the randomness is managed server-side by the XKMS backend.
// The opts parameter is used to determine the hash algorithm to communicate
// to the server.
func (s *XKMSSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	req, err := newSignRequest(s.backend, s.keyID, s.publicKey, digest, opts)
	if err != nil {
		return nil, &ErrSignerSign{KeyID: s.keyID, Err: err}
	}
	if s.keyStore != types.StoreUnknown {
		req.KeyStore = string(s.keyStore)
	}
	resp, err := s.client.Sign(context.Background(), req)
	if err != nil {
		return nil, &ErrSignerSign{KeyID: s.keyID, Err: err}
	}

	return resp.Signature, nil
}

// newSignRequest is the sign request for a crypto.Signer call. An RSA or
// ECDSA caller passes the digest opts.HashFunc() produced (crypto.Signer's
// contract), so the request sets DataIsDigest and the service signs it as
// is instead of hashing it a second time. A pure Ed25519 caller passes the
// message with a zero hash, which the service signs unchanged. A digest
// whose length is not opts.HashFunc().Size() is refused before it is sent,
// so it is never signed as a digest it is not. For an RSA key,
// *rsa.PSSOptions ask for RSA-PSS with their salt length; any other opts ask
// for PKCS#1 v1.5.
func newSignRequest(backend, keyID string, pub crypto.PublicKey, digest []byte, opts crypto.SignerOpts) (*transport.SignRequest, error) {
	hashStr := ""
	if opts != nil {
		if h, ok := hashToString[opts.HashFunc()]; ok {
			hashStr = h
		}
	}
	dataIsDigest := false
	switch pub.(type) {
	case *rsa.PublicKey, *ecdsa.PublicKey:
		dataIsDigest = hashStr != ""
	}
	if dataIsDigest && len(digest) != opts.HashFunc().Size() {
		return nil, fmt.Errorf("%w: digest is %d bytes, %s needs %d", errDigestLength, len(digest), hashStr, opts.HashFunc().Size())
	}
	req := &transport.SignRequest{
		Backend:      backend,
		KeyID:        keyID,
		Data:         digest,
		Hash:         hashStr,
		DataIsDigest: dataIsDigest,
	}
	pss, isPSS := opts.(*rsa.PSSOptions)
	if _, isRSA := pub.(*rsa.PublicKey); !isRSA || !isPSS {
		return req, nil
	}
	if !dataIsDigest {
		return nil, fmt.Errorf("%w: hash %d is not supported", errPSSOptions, uint(pss.Hash))
	}
	req.Padding = "pss"
	switch {
	case pss.SaltLength == rsa.PSSSaltLengthEqualsHash:
		// The service reads a length in bytes, and zero as automatic.
		req.SaltLength = pss.Hash.Size()
	case pss.SaltLength >= rsa.PSSSaltLengthAuto:
		req.SaltLength = pss.SaltLength
	default:
		return nil, fmt.Errorf("%w: salt length %d", errPSSOptions, pss.SaltLength)
	}
	return req, nil
}

// XKMSSigner signs images when its KMSKey names a KMS store.
var _ ImageKMSSigner = (*XKMSSigner)(nil)

// errDigestLength is wrapped in the ErrSignerSign XKMSSigner.Sign returns when an RSA or ECDSA
// caller passes a digest whose length does not match opts.HashFunc().
var errDigestLength = errors.New("xkms signer: digest length does not match the hash")

// errPSSOptions is wrapped in the ErrSignerSign XKMSSigner.Sign returns for
// RSA-PSS options the service could not follow: no supported hash, or a
// negative salt length that is not one of crypto/rsa's.
var errPSSOptions = errors.New("xkms signer: invalid RSA-PSS options")

// XKMSDecrypter wraps an XKMS SDK client key into the crypto.Decrypter interface.
// This allows XKMS-managed keys to be used with standard Go TLS for RSA key
// exchange, enabling hardware-backed decryption operations transparently.
type XKMSDecrypter struct {
	client    Client
	backend   string
	keyID     string
	publicKey crypto.PublicKey
}

// Compile-time assertion that XKMSDecrypter implements crypto.Decrypter.
var _ crypto.Decrypter = (*XKMSDecrypter)(nil)

// NewXKMSDecrypter creates a crypto.Decrypter backed by an XKMS SDK client key.
// It fetches the public key from the specified backend and key ID, parsing
// the PEM-encoded public key from the server response.
func NewXKMSDecrypter(client Client, backend, keyID string) (*XKMSDecrypter, error) {
	pub, err := fetchPublicKey(client, backend, keyID)
	if err != nil {
		return nil, &ErrDecrypterKeyFetch{KeyID: keyID, Backend: backend, Err: err}
	}
	return &XKMSDecrypter{
		client:    client,
		backend:   backend,
		keyID:     keyID,
		publicKey: pub,
	}, nil
}

// Public returns the public key associated with the XKMS-managed private key.
func (d *XKMSDecrypter) Public() crypto.PublicKey {
	return d.publicKey
}

// Decrypt decrypts the ciphertext with the XKMS-managed key. The rand parameter
// is ignored because the randomness is managed server-side by the XKMS backend.
// The opts parameter is currently unused but reserved for future OAEP label support.
func (d *XKMSDecrypter) Decrypt(_ io.Reader, ciphertext []byte, _ crypto.DecrypterOpts) ([]byte, error) {
	resp, err := d.client.Decrypt(context.Background(), &transport.DecryptRequest{
		Backend:    d.backend,
		KeyID:      d.keyID,
		Ciphertext: ciphertext,
	})
	if err != nil {
		return nil, &ErrDecrypterDecrypt{KeyID: d.keyID, Err: err}
	}

	return resp.Plaintext, nil
}

// fetchPublicKey retrieves and parses the PEM-encoded public key for a key
// from the XKMS server. This is shared by both XKMSSigner and XKMSDecrypter.
func fetchPublicKey(client Client, backend, keyID string) (crypto.PublicKey, error) {
	resp, err := client.GetKey(context.Background(), backend, keyID)
	if err != nil {
		return nil, err
	}

	return parsePublicKeyPEM(resp.PublicKeyPEM)
}

// parsePublicKeyPEM decodes a PEM-encoded public key and returns the parsed
// crypto.PublicKey.
func parsePublicKeyPEM(pemStr string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		return nil, &ErrSignerParsePEM{KeyID: "unknown", Err: errNoPEMBlock}
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

// errNoPEMBlock is a sentinel used when PEM decoding yields no block.
var errNoPEMBlock = &XKMSError{
	Code:    ErrCodeInvalidRequest,
	Message: "no PEM block found in public key data",
}

// ---------------------------------------------------------------------------
// AES-GCM encryption/decryption re-exported from pkg/crypto/aesgcm.
// These allow SDK consumers to perform AES-256-GCM authenticated encryption
// without importing the internal aesgcm package directly.
// ---------------------------------------------------------------------------

// AES-GCM constants re-exported from pkg/crypto/aesgcm.
const (
	// AESGCMKeySize is the required AES-256 key size in bytes (32).
	AESGCMKeySize = aesgcm.KeySize

	// AESGCMNonceSize is the GCM standard nonce size in bytes (12).
	AESGCMNonceSize = aesgcm.NonceSize

	// AESGCMTagSize is the GCM authentication tag size in bytes (16).
	AESGCMTagSize = aesgcm.TagSize

	// AESGCMOverhead is the total overhead added to plaintext (nonce + tag).
	AESGCMOverhead = aesgcm.Overhead
)

// AES-GCM functions re-exported from pkg/crypto/aesgcm.
var (
	// AESGCMEncrypt encrypts plaintext using AES-256-GCM with a random nonce.
	// The key must be exactly 32 bytes (AES-256).
	// Returns [nonce:12][ciphertext+tag] on success.
	AESGCMEncrypt = aesgcm.Encrypt

	// AESGCMDecrypt decrypts ciphertext produced by AESGCMEncrypt.
	// The key must be exactly 32 bytes (AES-256).
	// Input format: [nonce:12][ciphertext+tag]
	AESGCMDecrypt = aesgcm.Decrypt

	// AESGCMEncryptWithAAD encrypts plaintext using AES-256-GCM with additional
	// authenticated data (AAD). The key must be exactly 32 bytes (AES-256).
	// Returns [nonce:12][ciphertext+tag] on success.
	AESGCMEncryptWithAAD = aesgcm.EncryptWithAAD

	// AESGCMDecryptWithAAD decrypts ciphertext produced by AESGCMEncryptWithAAD
	// with the same additional authenticated data. The key must be exactly 32 bytes
	// (AES-256). Input format: [nonce:12][ciphertext+tag]
	AESGCMDecryptWithAAD = aesgcm.DecryptWithAAD
)

// AES-GCM sentinel errors re-exported from pkg/crypto/aesgcm.
var (
	// AESGCMErrInvalidKeySize is returned when the key is not exactly 32 bytes.
	AESGCMErrInvalidKeySize = aesgcm.ErrInvalidKeySize

	// AESGCMErrCiphertextTooShort is returned when the ciphertext is shorter
	// than the minimum size of NonceSize + TagSize (28 bytes).
	AESGCMErrCiphertextTooShort = aesgcm.ErrCiphertextTooShort

	// AESGCMErrDecryptionFailed is returned when GCM authentication fails.
	AESGCMErrDecryptionFailed = aesgcm.ErrDecryptionFailed
)

// ---------------------------------------------------------------------------
// Secure memory utilities.
//
// go-xkms holds no locked-memory implementation of its own: raw key bytes
// live in go-enclave MemoryEnclaves, admitted via its Allocator. SDK
// consumers that need MemoryEnclave, Allocator or WipeAll import
// "github.com/jeremyhahn/go-enclave" directly — it is already a public
// dependency of this module, not an internal package this SDK needs to
// hide. SecureMemZero remains re-exported because it is a plain wipe
// helper existing consumers call without a MemoryEnclave in hand.
// ---------------------------------------------------------------------------

// SecureMemZero overwrites the byte slice with zeros. This is used to clear
// sensitive data like keys and passwords from memory. It is a re-export of
// enclave.Wipe.
var SecureMemZero = enclave.Wipe

// ---------------------------------------------------------------------------
// Random number generation re-exported from pkg/crypto/rand.
// These allow SDK consumers to create configurable RNG resolvers backed by
// hardware (TPM2, PKCS#11) or software sources without importing the
// internal rand package directly.
// ---------------------------------------------------------------------------

// RNG mode constants re-exported from pkg/crypto/rand.
const (
	// RandModeAuto automatically selects the best available RNG.
	// Preference order: TPM2 > PKCS#11 > Software
	RandModeAuto = rand.ModeAuto

	// RandModeSoftware uses crypto/rand (stdlib secure random).
	RandModeSoftware = rand.ModeSoftware

	// RandModeTPM2 uses Trusted Platform Module 2.0 hardware RNG.
	RandModeTPM2 = rand.ModeTPM2

	// RandModePKCS11 uses PKCS#11 hardware security module RNG.
	RandModePKCS11 = rand.ModePKCS11
)

// RNG types re-exported from pkg/crypto/rand.
type (
	// RandMode specifies which RNG source to use.
	RandMode = rand.Mode

	// RandConfig contains RNG configuration.
	RandConfig = rand.Config

	// RandTPM2Config contains TPM2-specific RNG configuration.
	RandTPM2Config = rand.TPM2Config

	// RandPKCS11Config contains PKCS#11-specific RNG configuration.
	RandPKCS11Config = rand.PKCS11Config

	// RandSource represents a random number generator source.
	RandSource = rand.Source

	// RandResolver provides the main interface for generating random numbers.
	// It implements io.Reader, making it compatible with crypto/rand.Reader.
	RandResolver = rand.Resolver
)

// RNG functions re-exported from pkg/crypto/rand.
var (
	// RandNewResolver creates a new RNG resolver with the given configuration.
	// Accepts nil (auto mode), a rand.Mode string, or a *rand.Config.
	// Returns an error if the primary mode is unavailable and no fallback
	// is configured.
	RandNewResolver = rand.NewResolver
)
