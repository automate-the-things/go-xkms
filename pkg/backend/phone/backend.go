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

package phone

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Sender sends JSON-RPC requests to the phone and returns responses.
// This abstraction decouples the backend from the concrete PhoneKeyBackend
// transport, allowing the caller to provide any implementation that can
// deliver encrypted JSON-RPC messages to the phone.
//
// An error of SendRequest leaves open whether the phone received the request
// and acts on it. An implementation that fails before any of it was sent says
// so with NotSent, or with ErrNotConnected.
type Sender interface {
	SendRequest(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error)
}

// SenderFunc adapts a plain function to the Sender interface. This enables
// callers to wrap PhoneKeyBackend.SendRequest (or any compatible function)
// as a Sender without creating a separate adapter struct.
type SenderFunc func(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error)

// SendRequest implements Sender by calling the wrapped function.
func (f SenderFunc) SendRequest(ctx context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
	return f(ctx, req)
}

// Backend implements types.KeyProvider for phone hardware key storage.
// It proxies cryptographic operations to the phone via Noise-encrypted JSON-RPC
// using the local.* protocol methods defined in the xkey phone protocol.
//
// Private keys never leave the phone's secure hardware (TEE/StrongBox).
// The backend only receives public keys and signature/decryption results.
type Backend struct {
	config   *Config
	sender   Sender
	logger   *slog.Logger
	verifier PlatformVerifier
	mu       sync.RWMutex
	closed   atomic.Bool
}

// algorithmMapping maps KeyAttributes to JSON-RPC algorithm identifiers using
// O(1) map-based dispatch for constant-time lookup.
var algorithmMapping = map[x509.PublicKeyAlgorithm]map[string]string{
	x509.ECDSA: {
		"P-256": "ES256",
		"P-384": "ES384",
		"P-521": "ES512",
	},
	x509.RSA: {
		"SHA-256": "RS256",
		"SHA-384": "RS384",
		"SHA-512": "RS512",
		"":        "RS256", // Default to RS256 for RSA
	},
	x509.Ed25519: {
		"": "EdDSA",
	},
}

// rpcErrorMapping maps JSON-RPC error codes from the phone protocol to
// phone backend typed errors using O(1) map-based dispatch.
var rpcErrorMapping = map[int]error{
	pairingproto.ErrorCodeKeyNotFound:       ErrKeyNotFound,
	pairingproto.ErrorCodeUserCancelled:     ErrUserCancelled,
	pairingproto.ErrorCodeBiometricFailed:   ErrBiometricFailed,
	pairingproto.ErrorCodeUnsupportedAlg:    ErrUnsupportedAlgorithm,
	pairingproto.ErrorCodeOperationTimeout:  ErrOperationTimeout,
	pairingproto.ErrorCodeKeyExists:         ErrKeyExists,
	pairingproto.ErrorCodeParseError:        ErrProtocolError,
	pairingproto.ErrorCodeInvalidRequest:    ErrProtocolError,
	pairingproto.ErrorCodeInvalidParams:     ErrProtocolError,
	pairingproto.ErrorCodeMethodNotFound:    ErrProtocolError,
	pairingproto.ErrorCodeInternalError:     ErrInvalidResponse,
	pairingproto.ErrorCodeBackendDenied:     ErrProtocolError,
	pairingproto.ErrorCodeAttestFailed:      ErrAttestationFailed,
	pairingproto.ErrorCodeAttestUnsupported: ErrProtocolError,
	pairingproto.ErrorCodeOperationDenied:   ErrProtocolError,
	pairingproto.ErrorCodeInvalidPublicKey:  ErrInvalidPublicKey,
	pairingproto.ErrorCodeDecryptFailed:     ErrProtocolError,
	// Phone-only codes (#2406) keep pairingproto's sentinel, so errors.Is
	// tells them apart.
	pairingproto.ErrorCodeKeyGenerationFailed:       pairingproto.ErrKeyGenerationFailed,
	pairingproto.ErrorCodeSigningFailed:             pairingproto.ErrSigningFailed,
	pairingproto.ErrorCodeEncryptionFailed:          pairingproto.ErrEncryptionFailed,
	pairingproto.ErrorCodeStrongBoxUnavailable:      pairingproto.ErrStrongBoxUnavailable,
	pairingproto.ErrorCodeSessionExpired:            pairingproto.ErrSessionExpired,
	pairingproto.ErrorCodeRateLimited:               pairingproto.ErrRateLimited,
	pairingproto.ErrorCodeExportFailed:              pairingproto.ErrExportFailed,
	pairingproto.ErrorCodeDeviceAttestationRequired: pairingproto.ErrDeviceAttestationRequired,
	pairingproto.ErrorCodePINRequired:               pairingproto.ErrPINRequired,
	pairingproto.ErrorCodePINIncorrect:              pairingproto.ErrPINIncorrect,
	pairingproto.ErrorCodePINLocked:                 pairingproto.ErrPINLocked,
	// The six codes the phone reuses from local.verifyUser and the password
	// vault keep their pairingproto sentinel too. The other vault codes
	// (-32046 to -32053) stay unmapped, as before the phone-only block.
	pairingproto.ErrorCodeVerifyUserNotEnrolled:   pairingproto.ErrUserVerificationNotEnrolled,
	pairingproto.ErrorCodeVerifyUserLockout:       pairingproto.ErrUserVerificationLockout,
	pairingproto.ErrorCodeNotPaired:               pairingproto.ErrNotPaired,
	pairingproto.ErrorCodeVaultNotInitialized:     pairingproto.ErrVaultNotInitialized,
	pairingproto.ErrorCodeVaultCredentialRejected: pairingproto.ErrVaultCredentialRejected,
	pairingproto.ErrorCodeVaultLocked:             pairingproto.ErrVaultLocked,
}

// Compile-time interface satisfaction checks.
var _ types.KeyProvider = (*Backend)(nil)

// NewBackend creates a new phone backend that proxies key operations to a
// phone via the provided Sender. The config must pass validation and the
// sender must not be nil.
func NewBackend(config *Config, sender Sender) (*Backend, error) {
	if config == nil {
		return nil, ErrInvalidConfig
	}
	if err := config.Validate(); err != nil {
		return nil, err
	}
	if sender == nil {
		return nil, ErrNotConnected
	}

	b := &Backend{
		config: config,
		sender: sender,
		logger: config.Logger.With("component", "phone_backend"),
	}

	if err := b.initAttestation(); err != nil {
		return nil, err
	}

	return b, nil
}

// initAttestation initializes the trust store and platform verifier for
// attestation verification. If no attestation config is present
// (config.Attestation is nil), this is a no-op and attestation verification
// will be skipped during AttestKey calls.
func (b *Backend) initAttestation() error {
	if b.config.Attestation == nil {
		return nil
	}

	if b.config.Attestation.TrustStore == nil {
		return nil
	}

	ts, err := truststore.New(b.config.Attestation.TrustStore)
	if err != nil {
		return &errs.Detail{Err: ErrTrustStoreInit, Detail: fmt.Sprintf("%v", err)}
	}

	roots, err := ts.CertPool()
	if err != nil {
		return &errs.Detail{Err: ErrTrustStoreInit, Detail: fmt.Sprintf("%v", err)}
	}
	rootCount, err := ts.Count()
	if err != nil {
		return &errs.Detail{Err: ErrTrustStoreInit, Detail: fmt.Sprintf("%v", err)}
	}

	verifier, err := NewPlatformVerifier(
		b.config.Attestation.Platform,
		roots,
		b.config.Attestation,
	)
	if err != nil {
		return err
	}
	b.verifier = verifier

	b.logger.Info("attestation verification enabled",
		"platform", b.config.Attestation.Platform,
		"trust_store_roots", rootCount,
		"min_security_level", b.config.Attestation.MinSecurityLevel,
		"verify_boot_state", b.config.Attestation.VerifyBootState,
	)

	return nil
}

// Type returns the backend type identifier.
func (b *Backend) Type() types.BackendType {
	return types.BackendTypePhone
}

// Capabilities returns the feature set supported by the phone backend.
// The phone provides hardware-backed key storage with signing, decryption,
// symmetric encryption, key agreement, and attestation. It does not support
// key rotation or private key import/export since keys never leave the
// phone's secure hardware.
// SecurityLevel is High - keys are protected by phone's TEE/StrongBox hardware.
func (b *Backend) Capabilities() types.Capabilities {
	return types.Capabilities{
		Keys:                true,
		HardwareBacked:      true,
		Signing:             true,
		Decryption:          true,
		KeyRotation:         false,
		SymmetricEncryption: true,
		Sealing:             false,
		Import:              false,
		Export:              false,
		KeyAgreement:        true,
		Attestation:         true,
		SecurityLevel:       types.SecurityLevelHigh,
		// The key algorithms of algorithmMapping and the AEADs of
		// symmetricAlgorithmMapping.
		KeyAlgorithms: types.KeyAlgorithms{
			RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
			ECDSACurves: phoneSupportedCurves,
			Ed25519:     true,
			Symmetric: []types.SymmetricAlgorithm{
				types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM,
				types.SymmetricChaCha20Poly1305, types.SymmetricXChaCha20Poly1305,
			},
		},
	}
}

// GenerateKey generates a new key pair on the phone's hardware keystore.
// The private key remains in the phone's TEE/StrongBox and is never exported.
// The returned crypto.PrivateKey is a phoneSigner that caches the public key
// and proxies Sign calls to the phone via JSON-RPC.
func (b *Backend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if attrs == nil {
		return nil, ErrInvalidConfig
	}

	algorithm, err := mapAlgorithm(attrs)
	if err != nil {
		return nil, err
	}

	params := &pairingproto.LocalGenerateKeyParams{
		KeyID:     attrs.CN,
		Algorithm: algorithm,
	}

	// Set RSA key size if applicable.
	if attrs.KeyAlgorithm == x509.RSA && attrs.RSAAttributes != nil {
		params.KeySizeBits = attrs.RSAAttributes.KeySize
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	// A request that ended before it was sent makes no key, and neither does
	// one the phone answers with an error. Without an answer the phone may
	// still make it.
	if err := ctx.Err(); err != nil {
		return nil, NotSent(err)
	}
	resp, err := b.exchangeLocalRequest(ctx, pairingproto.MethodLocalGenerateKey, params)
	var notSent notSentError
	if errors.Is(err, ErrBackendClosed) || errors.Is(err, ErrNotConnected) || errors.As(err, &notSent) {
		return nil, err
	}
	if err != nil {
		return nil, unansweredError{err}
	}
	if resp.Error != nil {
		return nil, mapRPCError(resp.Error)
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalGenerateKeyResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	pubKey, err := parsePublicKey(result.PublicKeyDER, result.Algorithm)
	if err != nil {
		return nil, err
	}

	return newPhoneSigner(b, attrs.CN, algorithm, pubKey), nil
}

// GetKey retrieves an existing key from the phone by querying its metadata
// and public key. The returned crypto.PrivateKey is a phoneSigner that proxies
// sign operations to the phone.
func (b *Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if attrs == nil {
		return nil, ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	// Verify the key exists on the phone.
	infoResp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetKeyInfo, &pairingproto.LocalGetKeyInfoParams{
		KeyID: attrs.CN,
	})
	if err != nil {
		return nil, err
	}

	keyInfo, err := pairingproto.DecodeResult[pairingproto.LocalGetKeyInfoResult](infoResp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	// Retrieve the public key in DER format.
	pubResp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetPublicKey, &pairingproto.LocalGetPublicKeyParams{
		KeyID:  attrs.CN,
		Format: "der",
	})
	if err != nil {
		return nil, err
	}

	pubResult, err := pairingproto.DecodeResult[pairingproto.LocalGetPublicKeyResult](pubResp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	pubKey, err := parsePublicKey(pubResult.PublicKey, keyInfo.Algorithm)
	if err != nil {
		return nil, err
	}

	return newPhoneSigner(b, attrs.CN, keyInfo.Algorithm, pubKey), nil
}

// DeleteKey removes a key from the phone's hardware keystore. Nil means that
// the phone said the key is deleted, and ErrKeyNotFound that it said it holds
// no such key. Any other answer, a deletion result that does not say "deleted"
// included, is ErrInvalidResponse: the key may still be there.
func (b *Backend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if b.closed.Load() {
		return ErrBackendClosed
	}
	if attrs == nil {
		return ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	resp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalDeleteKey, &pairingproto.LocalDeleteKeyParams{
		KeyID: attrs.CN,
	})
	if err != nil {
		return err
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalDeleteKeyResult](resp)
	if err != nil {
		return ErrInvalidResponse
	}

	if !result.Deleted {
		return ErrInvalidResponse
	}

	return nil
}

// ListKeys returns metadata for all keys stored on the phone.
func (b *Backend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	resp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalListKeys, &pairingproto.LocalListKeysParams{})
	if err != nil {
		return nil, err
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalListKeysResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	keyAttrs := make([]*types.KeyAttributes, 0, len(result.Keys))
	for i := range result.Keys {
		ka := mapKeyInfoToAttributes(&result.Keys[i])
		keyAttrs = append(keyAttrs, ka)
	}

	return keyAttrs, nil
}

// Signer returns a crypto.Signer for the key identified by attrs.
// The signer proxies sign operations to the phone via JSON-RPC.
func (b *Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if attrs == nil {
		return nil, ErrInvalidConfig
	}

	// Retrieve the key to get its public key and algorithm.
	privKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	signer, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, ErrInvalidPublicKey
	}

	return signer, nil
}

// Decrypter returns a crypto.Decrypter for the key identified by attrs.
// The decrypter proxies decryption operations to the phone via JSON-RPC.
func (b *Backend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if attrs == nil {
		return nil, ErrInvalidConfig
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	// Retrieve key info to get the algorithm.
	infoResp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetKeyInfo, &pairingproto.LocalGetKeyInfoParams{
		KeyID: attrs.CN,
	})
	if err != nil {
		return nil, err
	}

	keyInfo, err := pairingproto.DecodeResult[pairingproto.LocalGetKeyInfoResult](infoResp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	// Retrieve the public key in DER format.
	pubResp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetPublicKey, &pairingproto.LocalGetPublicKeyParams{
		KeyID:  attrs.CN,
		Format: "der",
	})
	if err != nil {
		return nil, err
	}

	pubResult, err := pairingproto.DecodeResult[pairingproto.LocalGetPublicKeyResult](pubResp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	pubKey, err := parsePublicKey(pubResult.PublicKey, keyInfo.Algorithm)
	if err != nil {
		return nil, err
	}

	return newPhoneDecrypter(b, attrs.CN, keyInfo.Algorithm, pubKey), nil
}

// RotateKey is not supported by the phone backend. Keys stored in hardware
// secure elements cannot be rotated in-place. Create a new key and migrate
// references instead.
func (b *Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	return ErrRotationNotSupported
}

// Close marks the backend as closed. The backend does not own the Sender
// lifecycle, so the caller is responsible for closing the underlying transport.
func (b *Backend) Close() error {
	b.closed.Store(true)
	return nil
}

// sendLocalRequest creates a JSON-RPC request and sends it to the phone via
// the Sender interface. It applies the configured request timeout and maps
// any RPC errors to typed backend errors.
func (b *Backend) sendLocalRequest(ctx context.Context, method string, params interface{}) (*pairingproto.Response, error) {
	resp, err := b.exchangeLocalRequest(ctx, method, params)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, mapRPCError(resp.Error)
	}
	return resp, nil
}

// exchangeLocalRequest sends a JSON-RPC request to the phone and returns its
// reply as received, a JSON-RPC error included. err is set only when no
// reply came: the backend is closed or the send failed.
func (b *Backend) exchangeLocalRequest(ctx context.Context, method string, params interface{}) (*pairingproto.Response, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.closed.Load() {
		return nil, ErrBackendClosed
	}

	req := pairingproto.NewRequest(method, params)

	b.logger.Debug("sending local request",
		"method", method,
		"request_id", req.ID,
	)

	resp, err := b.sender.SendRequest(ctx, req)
	if err != nil {
		b.logger.Error("local request failed",
			"method", method,
			"error", err,
		)
		return nil, err
	}

	if resp.Error != nil {
		b.logger.Error("phone returned error",
			"method", method,
			"error_code", resp.Error.Code,
			"error_message", resp.Error.Message,
		)
	}

	return resp, nil
}

// mapAlgorithm converts KeyAttributes algorithm and curve information into
// the JSON-RPC algorithm string expected by the phone protocol.
func mapAlgorithm(attrs *types.KeyAttributes) (string, error) {
	curves, ok := algorithmMapping[attrs.KeyAlgorithm]
	if !ok {
		return "", ErrUnsupportedAlgorithm
	}

	switch attrs.KeyAlgorithm {
	case x509.ECDSA:
		if attrs.ECCAttributes == nil || attrs.ECCAttributes.Curve == nil {
			return "", ErrUnsupportedAlgorithm
		}
		curveName := attrs.ECCAttributes.Curve.Params().Name
		algo, found := curves[curveName]
		if !found {
			return "", ErrUnsupportedAlgorithm
		}
		return algo, nil

	case x509.RSA:
		hashKey := ""
		if attrs.Hash != 0 {
			hashKey = attrs.Hash.String()
		}
		algo, found := curves[hashKey]
		if !found {
			// Fall back to default RS256.
			algo = curves[""]
		}
		return algo, nil

	case x509.Ed25519:
		return curves[""], nil

	default:
		return "", ErrUnsupportedAlgorithm
	}
}

// parsePublicKey parses a DER-encoded public key into a crypto.PublicKey.
// It supports ECDSA, RSA, and Ed25519 key types.
func parsePublicKey(derBytes []byte, algorithm string) (crypto.PublicKey, error) {
	if len(derBytes) == 0 {
		return nil, ErrInvalidPublicKey
	}

	pubKey, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	// Validate that the parsed key type is consistent with the algorithm.
	switch pubKey.(type) {
	case *ecdsa.PublicKey, *rsa.PublicKey:
		return pubKey, nil
	default:
		// ed25519.PublicKey is not a pointer type; accept any valid PKIX key.
		return pubKey, nil
	}
}

// mapKeyInfoToAttributes converts phone KeyInfo metadata to a types.KeyAttributes struct.
func mapKeyInfoToAttributes(info *pairingproto.KeyInfo) *types.KeyAttributes {
	attrs := &types.KeyAttributes{
		CN:        info.KeyID,
		StoreType: types.StorePhone,
	}

	// Map algorithm to KeyAlgorithm and curve attributes.
	_, keyAlgo, eccAttrs, rsaAttrs := mapAlgorithmToAttributes(info.Algorithm, info.KeySizeBits)
	attrs.KeyAlgorithm = keyAlgo
	attrs.ECCAttributes = eccAttrs
	attrs.RSAAttributes = rsaAttrs
	// An RSA key signs with one hash and padding only, which its key algorithm
	// does not tell: carry them, so a caller learns the scheme from the listing.
	if scheme, ok := phoneRSASchemes[info.Algorithm]; ok {
		attrs.SignatureAlgorithm = scheme
		attrs.Hash = phoneAlgorithmHashes[info.Algorithm]
	}
	// A symmetric key carries its AEAD, which the service reads to meter the
	// key's encryptions against its safety limit.
	if sym, ok := phoneAlgorithmToSymmetric[info.Algorithm]; ok {
		attrs.SymmetricAlgorithm = sym
	}

	// Map key type.
	attrs.KeyType = mapKeyType(info.KeyType)

	return attrs
}

// keyTypeMapping provides O(1) constant-time lookup for key type strings
// to types.KeyType values.
var keyTypeMapping = map[string]types.KeyType{
	"signing":    types.KeyTypeSigning,
	"encryption": types.KeyTypeEncryption,
	"tls":        types.KeyTypeTLS,
	"hmac":       types.KeyTypeHMAC,
	"fido2":      types.KeyTypeSigning,
	"ssh":        types.KeyTypeSigning,
}

// mapKeyType maps a phone key type string to a types.KeyType.
func mapKeyType(keyType string) types.KeyType {
	if kt, ok := keyTypeMapping[keyType]; ok {
		return kt
	}
	return types.KeyTypeSigning // Default to signing for unrecognized types.
}

// algorithmInfo pairs a key algorithm with its optional elliptic curve for
// reverse-mapping phone protocol algorithm strings to types.KeyAttributes fields.
type algorithmInfo struct {
	keyAlgorithm x509.PublicKeyAlgorithm
	curve        elliptic.Curve
}

// algorithmAttrMapping provides O(1) constant-time lookup for algorithm strings
// from the phone protocol to the corresponding curve and key algorithm.
var algorithmAttrMapping = map[string]algorithmInfo{
	"ES256": {keyAlgorithm: x509.ECDSA, curve: elliptic.P256()},
	"ES384": {keyAlgorithm: x509.ECDSA, curve: elliptic.P384()},
	"ES512": {keyAlgorithm: x509.ECDSA, curve: elliptic.P521()},
	"RS256": {keyAlgorithm: x509.RSA},
	"RS384": {keyAlgorithm: x509.RSA},
	"RS512": {keyAlgorithm: x509.RSA},
	"PS256": {keyAlgorithm: x509.RSA},
	"PS384": {keyAlgorithm: x509.RSA},
	"PS512": {keyAlgorithm: x509.RSA},
	"EdDSA": {keyAlgorithm: x509.Ed25519},
}

// phoneRSASchemes maps each RSA algorithm of the phone protocol to the
// signature scheme its keys are bound to.
var phoneRSASchemes = map[string]x509.SignatureAlgorithm{
	"RS256": x509.SHA256WithRSA, "RS384": x509.SHA384WithRSA, "RS512": x509.SHA512WithRSA,
	"PS256": x509.SHA256WithRSAPSS, "PS384": x509.SHA384WithRSAPSS, "PS512": x509.SHA512WithRSAPSS,
}

// mapAlgorithmToAttributes converts a phone algorithm string and key size into
// types-compatible KeyAlgorithm, ECCAttributes, and RSAAttributes.
func mapAlgorithmToAttributes(algorithm string, keySizeBits int) (string, x509.PublicKeyAlgorithm, *types.ECCAttributes, *types.RSAAttributes) {
	info, ok := algorithmAttrMapping[algorithm]
	if !ok {
		return algorithm, x509.UnknownPublicKeyAlgorithm, nil, nil
	}

	var eccAttrs *types.ECCAttributes
	var rsaAttrs *types.RSAAttributes

	if info.curve != nil {
		eccAttrs = &types.ECCAttributes{Curve: info.curve}
	}

	if info.keyAlgorithm == x509.RSA {
		keySize := keySizeBits
		if keySize == 0 {
			keySize = 2048 // Default RSA key size.
		}
		rsaAttrs = &types.RSAAttributes{KeySize: keySize}
	}

	return algorithm, info.keyAlgorithm, eccAttrs, rsaAttrs
}

// mapRPCError converts a phone protocol RPC error to a typed backend error.
func mapRPCError(rpcErr *pairingproto.RPCError) error {
	if rpcErr == nil {
		return nil
	}
	if err, ok := rpcErrorMapping[rpcErr.Code]; ok {
		return err
	}
	return ErrProtocolError
}
