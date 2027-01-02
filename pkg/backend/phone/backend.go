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
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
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
// Private keys never leave the phone: they are held in its secure hardware
// (TEE/StrongBox), except an ML-DSA key the caller asked to be held in
// software (see GenerateKey). The backend only receives public keys and signature/decryption results.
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
	// ML-DSA (FIPS 204), keyed by the QuantumAttributes parameter set (#2405).
	x509.MLDSA: {
		string(types.QuantumAlgorithmMLDSA44): pairingproto.AlgorithmMLDSA44,
		string(types.QuantumAlgorithmMLDSA65): pairingproto.AlgorithmMLDSA65,
		string(types.QuantumAlgorithmMLDSA87): pairingproto.AlgorithmMLDSA87,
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
		QuantumSigning:      true,
		SecurityLevel:       types.SecurityLevelHigh,
		// The key algorithms of algorithmMapping and the AEADs of
		// symmetricAlgorithmMapping.
		KeyAlgorithms: types.KeyAlgorithms{
			RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
			ECDSACurves: phoneSupportedCurves,
			Ed25519:     true,
			MLDSA: []types.QuantumAlgorithm{
				types.QuantumAlgorithmMLDSA44, types.QuantumAlgorithmMLDSA65, types.QuantumAlgorithmMLDSA87,
			},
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
//
// An ML-DSA key is asked for in hardware, unless attrs.AttestLevel is
// types.AttestLevelSoftware, which asks for a software-held key. A phone that
// cannot make the set in hardware is answered with
// ErrHardwareBackingUnavailable, and no software key is asked for in its
// place. A key held elsewhere than asked is refused (checkMLDSABacking).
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

	_, isMLDSA := mldsaParameters(algorithm)
	if isMLDSA {
		params.KeyBacking = pairingproto.KeyBackingHardware
		if attrs.AttestLevel == types.AttestLevelSoftware {
			params.KeyBacking = pairingproto.KeyBackingSoftware
		}
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	resp, err := b.exchangeLocalRequest(ctx, pairingproto.MethodLocalGenerateKey, params)
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		if params.KeyBacking == pairingproto.KeyBackingHardware && resp.Error.Code == pairingproto.ErrorCodeFeatureUnavailable {
			return nil, &errs.Joined{Lead: ErrHardwareBackingUnavailable, Cause: pairingproto.ErrFeatureNotConfigured}
		}
		return nil, mapRPCError(resp.Error)
	}

	result, err := pairingproto.DecodeResult[pairingproto.LocalGenerateKeyResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	if isMLDSA {
		if err := checkMLDSABacking(attrs, phoneAttestLevel(result.SecurityLevel, false)); err != nil {
			return nil, err
		}
	}

	// The phone must return a key of the requested algorithm.
	if result.Algorithm != "" && result.Algorithm != algorithm {
		return nil, ErrInvalidResponse
	}

	pubKey, err := parsePublicKey(result.PublicKeyDER, algorithm)
	if err != nil {
		return nil, err
	}

	return newPhoneSigner(b, attrs.CN, algorithm, pubKey), nil
}

// GetKey retrieves an existing key from the phone by querying its metadata
// and public key. The returned crypto.PrivateKey is a phoneSigner that proxies
// sign operations to the phone.
//
// An ML-DSA key held in software is returned only for attrs whose AttestLevel
// is types.AttestLevelSoftware, as ListKeys reports it. A request that names
// an algorithm gets a key of it only, for ML-DSA one of the parameter set it
// names; any other key is refused with ErrInvalidResponse. Signer and Decrypter
// follow the same rules.
func (b *Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}
	if attrs == nil {
		return nil, ErrInvalidConfig
	}

	algorithm, pubKey, err := b.resolveKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	return newPhoneSigner(b, attrs.CN, algorithm, pubKey), nil
}

// resolveKey asks the phone for the key attrs name and returns its phone
// algorithm and public key. It refuses an ML-DSA key held elsewhere than attrs
// ask and a key of another algorithm than attrs name.
func (b *Backend) resolveKey(ctx context.Context, attrs *types.KeyAttributes) (string, crypto.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	algorithm, err := b.heldAlgorithm(ctx, attrs)
	if err != nil {
		return "", nil, err
	}
	der, err := b.fetchPublicKey(ctx, attrs, "der")
	if err != nil {
		return "", nil, err
	}
	pubKey, err := parseNamedKey(attrs, der, algorithm)
	if err != nil {
		return "", nil, err
	}
	return algorithm, pubKey, nil
}

// heldAlgorithm asks the phone what the key attrs name is and returns its
// phone algorithm. It refuses an ML-DSA key held elsewhere than attrs ask and
// an algorithm attrs do not name.
func (b *Backend) heldAlgorithm(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	// Verify the key exists on the phone.
	infoResp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetKeyInfo, &pairingproto.LocalGetKeyInfoParams{
		KeyID: attrs.CN,
	})
	if err != nil {
		return "", err
	}

	keyInfo, err := pairingproto.DecodeResult[pairingproto.LocalGetKeyInfoResult](infoResp)
	if err != nil {
		return "", ErrInvalidResponse
	}

	if _, isMLDSA := mldsaParameters(keyInfo.Algorithm); isMLDSA {
		if err := checkMLDSABacking(attrs, phoneAttestLevel(keyInfo.SecurityLevel, keyInfo.StrongBoxBacked)); err != nil {
			return "", err
		}
	}

	if err := checkNamedAlgorithm(attrs, keyInfo.Algorithm); err != nil {
		return "", err
	}
	return keyInfo.Algorithm, nil
}

// fetchPublicKey asks the phone for the public key attrs name in format and
// returns the bytes it answers.
func (b *Backend) fetchPublicKey(ctx context.Context, attrs *types.KeyAttributes, format string) ([]byte, error) {
	resp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetPublicKey, &pairingproto.LocalGetPublicKeyParams{
		KeyID:  attrs.CN,
		Format: format,
	})
	if err != nil {
		return nil, err
	}
	result, err := pairingproto.DecodeResult[pairingproto.LocalGetPublicKeyResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}
	return result.PublicKey, nil
}

// parseNamedKey parses a DER public key the phone sent for a key of algorithm,
// and refuses one that is not of that algorithm or of the family attrs name.
func parseNamedKey(attrs *types.KeyAttributes, der []byte, algorithm string) (crypto.PublicKey, error) {
	pubKey, err := parsePublicKey(der, algorithm)
	if err != nil {
		return nil, err
	}
	if err := checkNamedFamily(attrs, pubKey); err != nil {
		return nil, err
	}
	return pubKey, nil
}

// DeleteKey removes a key from the phone's hardware keystore.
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
		return ErrKeyNotFound
	}

	return nil
}

// HardwareMLDSA asks the phone which ML-DSA parameter sets it makes in
// hardware. The list is empty for a phone that makes none, or that does not
// say. Capabilities, which asks no phone, declares every set the backend
// knows.
func (b *Backend) HardwareMLDSA(ctx context.Context) ([]types.QuantumAlgorithm, error) {
	if b.closed.Load() {
		return nil, ErrBackendClosed
	}

	ctx, cancel := context.WithTimeout(ctx, b.config.RequestTimeout)
	defer cancel()

	resp, err := b.sendLocalRequest(ctx, pairingproto.MethodLocalGetCapabilities, nil)
	if err != nil {
		return nil, err
	}
	caps, err := pairingproto.DecodeResult[pairingproto.LocalGetCapabilitiesResult](resp)
	if err != nil {
		return nil, ErrInvalidResponse
	}

	var sets []types.QuantumAlgorithm
	for _, name := range caps.HardwareAlgorithms {
		if set := algorithmAttrMapping[name].quantum; set != "" {
			sets = append(sets, set)
		}
	}
	return sets, nil
}

// ListKeys returns metadata for all keys stored on the phone. AttestLevel says
// where the phone reports each key held; it is unset when the phone does not
// say.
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

	algorithm, pubKey, err := b.resolveKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	return newPhoneDecrypter(b, attrs.CN, algorithm, pubKey), nil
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
	keyAlgorithm := attrs.KeyAlgorithm
	if attrs.QuantumAttributes != nil {
		// A quantum key is named by its parameter set; KeyAlgorithm may be
		// unset. Attributes that also name a classical or symmetric key
		// contradict it, and neither is guessed to be the one meant.
		if namesOtherThanQuantum(attrs) {
			return "", ErrUnsupportedAlgorithm
		}
		keyAlgorithm = x509.MLDSA
	}
	curves, ok := algorithmMapping[keyAlgorithm]
	if !ok {
		return "", ErrUnsupportedAlgorithm
	}

	switch keyAlgorithm {
	case x509.MLDSA:
		if attrs.QuantumAttributes == nil {
			return "", ErrUnsupportedAlgorithm
		}
		algo, found := curves[string(attrs.QuantumAttributes.Algorithm)]
		if !found {
			return "", ErrUnsupportedAlgorithm
		}
		return algo, nil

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

// namesOtherThanQuantum reports whether attrs name a family, a curve, an RSA
// key size or a cipher, none of which an ML-DSA key has.
func namesOtherThanQuantum(attrs *types.KeyAttributes) bool {
	return (attrs.KeyAlgorithm != x509.UnknownPublicKeyAlgorithm && attrs.KeyAlgorithm != x509.MLDSA) ||
		(attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil) ||
		(attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0) ||
		attrs.SymmetricAlgorithm != ""
}

// parsePublicKey parses a DER-encoded public key into a crypto.PublicKey.
// It supports ECDSA, RSA, Ed25519 and ML-DSA key types. An ML-DSA algorithm
// takes only an ML-DSA key of its parameter set, and an ML-DSA key only its own
// algorithm.
func parsePublicKey(derBytes []byte, algorithm string) (crypto.PublicKey, error) {
	if len(derBytes) == 0 {
		return nil, ErrInvalidPublicKey
	}

	pubKey, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	// Validate that the parsed key type is consistent with the algorithm.
	params, isMLDSA := mldsaParameters(algorithm)
	if pk, ok := pubKey.(*mldsa.PublicKey); ok != isMLDSA || (ok && pk.Parameters() != params) {
		return nil, ErrInvalidPublicKey
	}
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
	if set := algorithmAttrMapping[info.Algorithm].quantum; set != "" {
		attrs.QuantumAttributes = &types.QuantumAttributes{Algorithm: set}
	}
	attrs.AttestLevel = phoneAttestLevel(info.SecurityLevel, info.StrongBoxBacked)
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

// algorithmInfo pairs a key algorithm with its optional elliptic curve or
// ML-DSA parameter set for
// reverse-mapping phone protocol algorithm strings to types.KeyAttributes fields.
type algorithmInfo struct {
	keyAlgorithm x509.PublicKeyAlgorithm
	curve        elliptic.Curve
	quantum      types.QuantumAlgorithm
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

	pairingproto.AlgorithmMLDSA44: {keyAlgorithm: x509.MLDSA, quantum: types.QuantumAlgorithmMLDSA44},
	pairingproto.AlgorithmMLDSA65: {keyAlgorithm: x509.MLDSA, quantum: types.QuantumAlgorithmMLDSA65},
	pairingproto.AlgorithmMLDSA87: {keyAlgorithm: x509.MLDSA, quantum: types.QuantumAlgorithmMLDSA87},
}

// mldsaParameters returns the crypto/mldsa parameter set of a phone ML-DSA
// algorithm name, and false for any other algorithm.
func mldsaParameters(algorithm string) (mldsa.Parameters, bool) {
	switch algorithm {
	case pairingproto.AlgorithmMLDSA44:
		return mldsa.MLDSA44(), true
	case pairingproto.AlgorithmMLDSA65:
		return mldsa.MLDSA65(), true
	case pairingproto.AlgorithmMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// phoneAttestLevel maps the security level the phone reports for a key to
// where the key is held. An older phone reports only the StrongBox flag. It is
// empty when the phone does not say, or names a level not known here.
func phoneAttestLevel(securityLevel string, strongBox bool) types.AttestLevel {
	switch securityLevel {
	case "tee", pairingproto.SecurityLevelTEE, pairingproto.SecurityLevelStrongBox:
		return types.AttestLevelHardware
	case pairingproto.SecurityLevelSoftware:
		return types.AttestLevelSoftware
	case "":
		if strongBox {
			return types.AttestLevelHardware
		}
	}
	return ""
}

// checkMLDSABacking refuses an ML-DSA key held elsewhere than attrs ask:
// ErrInsufficientSecurityLevel for one not reported in hardware, unless attrs
// ask for a software-held key, and then ErrInvalidResponse for one not
// reported in software.
func checkMLDSABacking(attrs *types.KeyAttributes, held types.AttestLevel) error {
	if attrs.AttestLevel == types.AttestLevelSoftware {
		if held != types.AttestLevelSoftware {
			return ErrInvalidResponse
		}
		return nil
	}
	if !held.IsHardware() {
		return ErrInsufficientSecurityLevel
	}
	return nil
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
