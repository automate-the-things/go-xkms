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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/kdf"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/validation"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// defaultECDHKeyLength is the derived-key length in bytes used when a
// DeriveKeyECDH request does not specify one. 32 bytes yields an AES-256 key.
const defaultECDHKeyLength = 32

// defaultDerivedKeyLength is the derived-key length in bytes used when a
// DeriveKey request does not specify one. 32 bytes yields an AES-256 key.
const defaultDerivedKeyLength = 32

// deriveKeyBridge describes how one DeriveKey algorithm name maps onto the
// canonical kdf package: which adapter implements it, and which of the
// request's KDF inputs that construction actually consumes.
//
// The applicability flags exist because the request type carries HKDF's
// vocabulary (Salt, Info) alongside SP 800-108's (Label, Context), and no
// construction consumes all four. A field the selected algorithm has no input
// for is refused rather than dropped: an ignored KDF input yields a key derived
// from parameters the caller did not choose, and the response looks exactly
// like a successful derivation.
type deriveKeyBridge struct {
	// newAdapter constructs the canonical adapter for this algorithm.
	newAdapter func() kdf.KDFAdapter

	// usesSaltInfo marks the extract-and-expand construction (HKDF), whose
	// inputs are the salt and the info string.
	usesSaltInfo bool

	// usesLabelContext marks the SP 800-108r1 modes, whose fixed input data
	// is assembled from a label and a context.
	usesLabelContext bool

	// usesSaltAsIV marks SP 800-108 Feedback Mode, the one construction with
	// an initial value K(0). The wire has no IV field, so the salt carries it;
	// this is the same convention DeriveKeyECDH uses (see buildECDHKDFParams).
	usesSaltAsIV bool
}

// kdfFactory provides O(1) dispatch for KDF algorithm selection. It is the only
// DeriveKey parameter assembly in the process: the gRPC service used to carry a
// second, independent one, and the two had already drifted — a salt supplied
// with SP 800-108 Feedback Mode became K(0) over gRPC and was silently dropped
// everywhere else, so the same request derived two different keys depending on
// which transport carried it.
var kdfFactory = map[string]deriveKeyBridge{
	"hkdf": {
		newAdapter:   func() kdf.KDFAdapter { return kdf.NewHKDFAdapter() },
		usesSaltInfo: true,
	},
	"sp800-108-counter": {
		newAdapter:       func() kdf.KDFAdapter { return kdf.NewSP800108CounterAdapter() },
		usesLabelContext: true,
	},
	"sp800-108-feedback": {
		newAdapter:       func() kdf.KDFAdapter { return kdf.NewSP800108FeedbackAdapter() },
		usesLabelContext: true,
		usesSaltAsIV:     true,
	},
	"sp800-108-double-pipeline": {
		newAdapter:       func() kdf.KDFAdapter { return kdf.NewSP800108DoublePipelineAdapter() },
		usesLabelContext: true,
	},
}

// kdfAlgorithms maps the wire-level KDF algorithm names to their canonical
// types.KDFAlgorithm values for O(1) lookup.
var kdfAlgorithms = map[string]types.KDFAlgorithm{
	"HKDF":               types.KDFAlgorithmHKDF,
	"SP800-108-COUNTER":  types.KDFAlgorithmSP800108Counter,
	"SP800-108-FEEDBACK": types.KDFAlgorithmSP800108Feedback,
	"SP800-56A":          types.KDFAlgorithmSP80056A,
	"X963":               types.KDFAlgorithmX963,

	// "RAW" is the wire name for "apply no KDF": the shared secret itself,
	// truncated to the requested length. It is PKCS#11's CKD_NULL. It has to
	// be a name a caller can say, distinct from saying nothing, because saying
	// nothing means "I did not choose" and resolves to HKDF.
	"RAW": types.KDFAlgorithmRaw,
}

// kdfHashNames maps a caller-supplied hash name, stripped of separators and
// upper-cased, to its canonical spelling.
// The SHA-1, SHA-224 and SHA3-224 spellings are here because the two
// concatenation KDFs accept those hashes (ANSI X9.63, SP 800-56A Rev. 3,
// PKCS#11 v3.0 CKD_SHA1_KDF / CKD_SHA224_KDF / CKD_SHA3_224_KDF). Normalizing
// them here does not admit them to HKDF or SP 800-108: types.KDFParams checks
// the name against the set the selected construction approves.
var kdfHashNames = map[string]string{
	"SHA1":    "SHA-1",
	"SHA224":  "SHA-224",
	"SHA256":  "SHA-256",
	"SHA384":  "SHA-384",
	"SHA512":  "SHA-512",
	"SHA3224": "SHA3-224",
	"SHA3256": "SHA3-256",
	"SHA3384": "SHA3-384",
	"SHA3512": "SHA3-512",
}

// parseKDFAlgorithm resolves a wire-level KDF algorithm name.
//
// An empty name selects HKDF, the documented default for ECDH key agreement
// when the caller does not name a KDF. A name that is present but unrecognized
// is an error.
//
// Falling back to HKDF for an unrecognized name is what this function used to
// do, and it is not detectable by the caller: "SP800-108-COUNTR" and
// "sp800_108_counter" both produced a valid-looking HKDF key and a success
// response, so a caller that believed it was deriving under SP 800-108 got
// keying material from a different construction with no indication of it.
func parseKDFAlgorithm(alg string) (types.KDFAlgorithm, error) {
	if alg == "" {
		return types.KDFAlgorithmHKDF, nil
	}
	parsed, ok := kdfAlgorithms[strings.ToUpper(alg)]
	if !ok {
		return "", &ErrValidation{
			Sentinel: ErrInvalidKDFAlgorithm,
			Detail:   "unsupported KDF algorithm: " + alg,
		}
	}
	return parsed, nil
}

// parseKDFHash normalizes a caller-supplied hash name to its canonical
// spelling. Empty input defaults to SHA-256; unrecognized input is returned
// unchanged so types.KDFParams.Validate reports it.
func parseKDFHash(hash string) string {
	if hash == "" {
		return "SHA-256"
	}
	if canonical, ok := kdfHashNames[strings.ToUpper(strings.ReplaceAll(hash, "-", ""))]; ok {
		return canonical
	}
	return hash
}

// signaturePaddingPKCS1v15 and signaturePaddingPSS are the wire-level values
// transport.SignRequest.Padding / transport.VerifyRequest.Padding accept.
const (
	signaturePaddingPKCS1v15 = "pkcs1v15"
	signaturePaddingPSS      = "pss"
)

// parseSignaturePadding resolves a caller-supplied RSA padding scheme name to
// a PSS/PKCS#1v1.5 selector for the given key algorithm.
//
// An empty name and the explicit name "pkcs1v15" both select PKCS#1 v1.5,
// which is today's only behaviour; this is what makes an empty Padding field
// on the wire fully backward compatible. "pss" selects RSASSA-PSS and is
// refused for any key algorithm other than RSA, since PSS has no ECDSA or
// Ed25519 analogue and silently falling back to PKCS#1 v1.5 or to the key's
// native scheme would sign under a scheme the caller did not ask for. Any
// other name is refused rather than mapped to a default, for the same reason
// ResolveHash refuses an unrecognized hash name.
func parseSignaturePadding(padding string, alg x509.PublicKeyAlgorithm) (isPSS bool, err error) {
	switch strings.ToLower(strings.TrimSpace(padding)) {
	case "", signaturePaddingPKCS1v15:
		return false, nil
	case signaturePaddingPSS:
		if alg != x509.RSA {
			return false, &ErrValidation{
				Sentinel: ErrInvalidKeyAlgorithm,
				Detail:   "RSA-PSS padding requires an RSA key, got: " + alg.String(),
			}
		}
		return true, nil
	default:
		return false, &ErrValidation{
			Sentinel: ErrInvalidSignatureScheme,
			Detail:   "unsupported signature padding: " + padding,
		}
	}
}

// checkSuppliedDigestLength verifies that a caller-supplied digest is the
// length the named hash function produces.
//
// It only applies when the caller set DataIsDigest and named a hash: that pair
// is an assertion that these bytes are the output of that function, and the
// length is the one part of the assertion the server can check. A digest of
// the wrong length is a caller error, and saying so is more useful than
// letting crypto/rsa report the same condition as "input must be hashed
// message" from inside a signing routine, or -- for ECDSA, which truncates
// whatever it is given (SEC 1 v2.0 section 4.1.3) -- than producing a valid
// signature over bytes that are not the digest the caller believes they are.
//
// A zero hash carries no length to check against: that is the "NONE" sentinel,
// where no hash function is involved at all and the caller's bytes are a
// complete DigestInfo or a bare digest of its own choosing.
func checkSuppliedDigestLength(dataIsDigest bool, h crypto.Hash, digest []byte) error {
	if !dataIsDigest || h == 0 {
		return nil
	}
	if len(digest) != h.Size() {
		return &ErrValidation{
			Sentinel: ErrInvalidHashFunction,
			Detail: fmt.Sprintf(
				"data_is_digest is set with hash %s, but data is %d bytes and %s produces %d",
				h.String(), len(digest), h.String(), h.Size()),
		}
	}
	return nil
}

// backendCapabilitySentinels lists the sentinel errors a Backend raises when
// it refuses an operation because the underlying hardware or service
// genuinely cannot perform it -- a capability boundary discovered while
// carrying out the operation, not a fault. backend.ErrOperationNotSupported is
// the one most backends share: PKCS#11's Decrypter and RotateKey, Azure Key
// Vault, GCP KMS, AWS KMS, Vault and the software backend all join it into
// their own errors for exactly this. TPM2 raises its own package-local
// sentinel instead for the refusal this list exists to classify: TPM2_Sign
// builds its own DigestInfo and rejects a caller-supplied one, and
// TPM2_RSA_Decrypt is refused outright on a sign-only key (see
// tpm2backend.ErrUnsupportedOperation, which TPM2's own Sign joins onto the
// TPM's error for exactly this reason). Both belong in one list rather than as
// per-backend special cases at each call site below, so a future backend with
// its own local sentinel for this shape has a single place to register it.
var backendCapabilitySentinels = []error{
	backend.ErrOperationNotSupported,
	tpm2backend.ErrUnsupportedOperation,
}

// isBackendCapabilityRefusal reports whether err is a backend's refusal to
// perform an operation because it is outside what the underlying hardware or
// service can do, as opposed to a transient or programming fault (a wrong
// PIN, a severed transport, a corrupted digest). The distinction matters all
// the way to the wire: a refusal classified as ErrOperationNotSupported here
// reaches gRPC as codes.Unimplemented (pkg/api/grpc/errors_keyops.go) and the
// PKCS#11 module as CKR_FUNCTION_NOT_SUPPORTED (pkg/pkcs11/module/errors.go),
// telling the caller "this token cannot do that" instead of the generic
// CKR_FUNCTION_FAILED a fault would report.
func isBackendCapabilityRefusal(err error) bool {
	for _, sentinel := range backendCapabilitySentinels {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

// wrapOperationError classifies err as ErrOperationNotSupported when it is a
// backend capability refusal (see isBackendCapabilityRefusal), and otherwise
// wraps it under fallback exactly as before. An error that is not a known
// capability sentinel keeps its original classification, so an unrelated
// failure is never reported as "not supported" -- that would be worse than
// today's generic fault, because a caller who retries a real fault believing
// the operation is categorically impossible will retry forever instead of
// retrying the operation that can actually succeed.
func wrapOperationError(fallback error, detail string, err error) error {
	if isBackendCapabilityRefusal(err) {
		return &ErrOperationWrap{Sentinel: ErrOperationNotSupported, Detail: detail, Err: err}
	}
	return &ErrOperationWrap{Sentinel: fallback, Detail: detail, Err: err}
}

// signingError classifies a signer's error. A signer that refuses the hash,
// padding or salt length of the request (backend.ErrInvalidAlgorithm) refuses
// what the caller asked for: that is a validation error with the signer's
// reason, as policyRefusal answers. A capability refusal, a signature the
// signer itself rejected (backend.ErrSignatureInvalid) and every other error
// keep the classification of wrapOperationError.
func signingError(err error) error {
	if errors.Is(err, backend.ErrInvalidAlgorithm) && !errors.Is(err, backend.ErrSignatureInvalid) && !isBackendCapabilityRefusal(err) {
		return &ErrValidation{Sentinel: err, Detail: err.Error()}
	}
	return wrapOperationError(ErrSigningFailed, "", err)
}

// Sign signs data using the specified key.
// For Ed25519 keys, pure signing is used (no pre-hashing); a phone key refuses
// a request that names a hash.
// For RSA keys, PKCS#1 v1.5 padding is used unless the request selects
// RSA-PSS. For ECDSA keys, the signature is ASN.1 DER on every backend; a
// backend's reply in another encoding is refused with ErrSignatureEncoding,
// as is a signer that reports no public key with a usable curve.
// The data is hashed with the specified hash algorithm before signing,
// unless the request's Hash is the "NONE" sentinel or DataIsDigest is set, in
// which case the caller-supplied bytes are signed directly (PKCS#11's raw
// CKM_RSA_PKCS and CKM_RSA_PKCS_PSS contracts respectively).
//
// The key's current version signs, and KeyVersion reports it; the signature
// itself stays in its standard format.
// Implements the CryptoServicer interface.
func (s *XKMSService) Sign(ctx context.Context, req *transport.SignRequest) (resp *transport.SignResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpSign, metricsBackend, start, err) }()

	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil sign request"}
	}

	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	if req.KeyStore != "" {
		// The caller admitted the key on the store type it checked (an
		// image signer accepts only a KMS store): a backend registered
		// again under the name as another kind of store never signs for it.
		if got := reportedStoreType(k.backend); got != req.KeyStore {
			return nil, &ErrOperationWrap{Sentinel: ErrKeyStoreChanged, Err: fmt.Errorf("backend %q reports store %q, the caller checked %q", validation.SanitizeForLog(req.Backend), got, validation.SanitizeForLog(req.KeyStore))}
		}
	}
	judged, err := s.permitSignature(ctx, k, signatureRequest{hash: req.Hash, padding: req.Padding, data: req.Data, variant: req.PreHash || len(req.Context) > 0})
	if err != nil {
		return nil, s.refuseSign(ctx, k, err)
	}
	if judged.hash != "" {
		chosen := *req
		chosen.Hash = judged.hash
		req = &chosen
	}
	// The version and scheme the caller checked are checked before the use
	// is counted, again under the record's lock after admission resolves k
	// to the version it charges (a rotation in between refuses the request
	// before its use is counted), and once more after: the version that
	// signs is the one checked last.
	if err := checkSignPins(req, k); err != nil {
		return nil, s.refuseSign(ctx, k, err)
	}
	// A pinned scheme is checked on the signer that will sign, before the
	// use is counted: a backend that resolves its key again for the signer
	// can hold a key of another family or curve than the attributes it
	// listed, and a refusal after the charge would spend a use (a
	// MaxUsageCount's last) on a request that signs nothing.
	// A call the policy governs signs with the signer the policy judged
	// (permitSignature), so a backend that resolves another key for a
	// later Signer call cannot sign outside the approved scheme.
	signer, signerVersion := judged.signer, judged.version
	if signer != nil && req.SignatureAlgorithm != "" {
		if err := checkPinnedKey(req, signer); err != nil {
			return nil, err
		}
	} else if req.SignatureAlgorithm != "" {
		cur, err := k.current()
		if err != nil {
			return nil, s.refuseSign(ctx, k, err)
		}
		if signer, err = pinnedSigner(ctx, k.backend, cur.attrs, req); err != nil {
			return nil, err
		}
		signerVersion = cur.number
	}
	if testHookSignBeforeAdmit != nil {
		testHookSignBeforeAdmit()
	}
	check := func(k *versionedKey) error {
		if err := checkSignPins(req, k); err != nil {
			return err
		}
		return checkSignerVersion(k, signer, signerVersion)
	}
	if err := s.admitKeyChecked(ctx, k, keypolicy.OpSign, check); err != nil {
		return nil, err
	}
	if err := check(k); err != nil {
		return nil, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, err
	}

	if signer != nil {
		resp, err = signWithSigner(signer, cur.attrs, req)
	} else {
		resp, err = signWith(ctx, k.backend, cur.attrs, req)
	}
	if err != nil {
		return nil, err
	}
	resp.KeyVersion = cur.number
	return resp, nil
}

// refuseSign returns the error a Sign call refused before admission fails
// with. A missing or unusable version is a key-use denial: the refusal goes
// through admission, which audits it, with a check that returns cause, so
// the use is refused even when a rotation has made a version usable since.
// Admission may refuse the use for a reason of its own, which it audits and
// this returns. Any other cause is returned as it is, with no event.
func (s *XKMSService) refuseSign(ctx context.Context, k *versionedKey, cause error) error {
	if _, reason, _ := keyUseDecision(cause); reason != KeyUseReasonVersionUnavailable {
		return cause
	}
	if err := s.admitKeyChecked(ctx, k, keypolicy.OpSign, func(*versionedKey) error { return cause }); err != nil {
		return err
	}
	return cause
}

// testHookSignBeforeAdmit, when set by a test, runs in Sign between the
// first check of the caller's pins and the use's admission.
var testHookSignBeforeAdmit func()

// testHookEncryptBeforeAdmit, when set by a test, runs in Encrypt and
// EncryptBatch between the first stored-secret policy check and the use's
// admission.
var testHookEncryptBeforeAdmit func()

// checkSignerVersion refuses, with keyversion.ErrVersionConflict, a signer
// checked before admission (pinnedSigner) for another version than the one
// k now uses: a rotation in between moved the request to a key nobody
// checked. A nil signer, resolved after admission, is not checked.
func checkSignerVersion(k *versionedKey, signer crypto.Signer, version uint32) error {
	if signer == nil {
		return nil
	}
	cur, err := k.current()
	if err != nil {
		return err
	}
	if cur.number != version {
		return &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf("the signer was checked on version %d, version %d is current", version, cur.number)}
	}
	return nil
}

// ecdsaDigestHashes maps the length of a caller-supplied ECDSA digest to the
// SHA-2 function that produced it. SHA-1 is deliberately absent.
var ecdsaDigestHashes = map[int]crypto.Hash{
	28: crypto.SHA224,
	32: crypto.SHA256,
	48: crypto.SHA384,
	64: crypto.SHA512,
}

// reportedStoreType is the store type GetBackend reports for b (its key
// provider's type), the value a caller checks and binds to a sign request
// as SignRequest.KeyStore. A backend without a key provider reports its own
// store type.
func reportedStoreType(b Backend) string {
	if kp := b.KeyProvider(); kp != nil {
		return string(kp.Type())
	}
	return string(b.Type())
}

// checkSignPins refuses req, with keyversion.ErrVersionConflict, when it
// names a version (SignRequest.KeyVersion) other than k's current one, or a
// scheme (SignRequest.SignatureAlgorithm) other than the one it selects on
// that version or the one the version records: the caller checked those, and
// no other version or scheme signs for it. A request that names neither is
// not checked.
func checkSignPins(req *transport.SignRequest, k *versionedKey) error {
	if req.KeyVersion == 0 && req.SignatureAlgorithm == "" {
		return nil
	}
	cur, err := k.current()
	if err != nil {
		return err
	}
	conflict := func(format string, args ...any) error {
		return &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf(format, args...)}
	}
	if req.KeyVersion != 0 && req.KeyVersion != cur.number {
		return conflict("the caller checked version %d, version %d is current", req.KeyVersion, cur.number)
	}
	if req.SignatureAlgorithm == "" {
		return nil
	}
	pinned := validation.SanitizeForLog(req.SignatureAlgorithm)
	selected, err := selectedSignScheme(req, cur.attrs)
	if err != nil {
		return err
	}
	if selected != req.SignatureAlgorithm {
		return conflict("the caller checked scheme %q, the request selects %q on version %d", pinned, selected, cur.number)
	}
	if cur.attrs.SignatureAlgorithm != x509.UnknownSignatureAlgorithm {
		if recorded := signatureSchemeName(cur.attrs.SignatureAlgorithm); recorded != req.SignatureAlgorithm {
			return conflict("the caller checked scheme %q, version %d records %q", pinned, cur.number, recorded)
		}
	}
	return nil
}

// selectedSignScheme is the cryptographic agility name of the scheme req
// selects on the key version attrs describes: its padding and hash, as
// signWith applies them. It is "" when the request selects no named scheme
// (raw PKCS #1 v1.5 under hash "NONE", a hash no scheme pairs with the key,
// the Ed25519ph or Ed25519ctx variant of an Ed25519 key, which pure Ed25519
// does not name).
func selectedSignScheme(req *transport.SignRequest, attrs *types.KeyAttributes) (string, error) {
	switch attrs.KeyAlgorithm {
	case x509.Ed25519:
		if req.PreHash || len(req.Context) > 0 {
			return "", nil
		}
		return signatureSchemeName(x509.PureEd25519), nil
	case x509.RSA, x509.ECDSA:
	default:
		return "", nil
	}
	isPSS, err := parseSignaturePadding(req.Padding, attrs.KeyAlgorithm)
	if err != nil {
		return "", err
	}
	h, err := ResolveHash(req.Hash)
	if err != nil {
		return "", err
	}
	var schemes map[crypto.Hash]x509.SignatureAlgorithm
	switch {
	case attrs.KeyAlgorithm == x509.ECDSA:
		if h == 0 {
			// signWith names the hash of a caller-built digest by its length.
			h = ecdsaDigestHashes[len(req.Data)]
		}
		schemes = map[crypto.Hash]x509.SignatureAlgorithm{
			crypto.SHA256: x509.ECDSAWithSHA256, crypto.SHA384: x509.ECDSAWithSHA384, crypto.SHA512: x509.ECDSAWithSHA512,
		}
	case isPSS:
		schemes = map[crypto.Hash]x509.SignatureAlgorithm{
			crypto.SHA256: x509.SHA256WithRSAPSS, crypto.SHA384: x509.SHA384WithRSAPSS, crypto.SHA512: x509.SHA512WithRSAPSS,
		}
	default:
		schemes = map[crypto.Hash]x509.SignatureAlgorithm{
			crypto.SHA256: x509.SHA256WithRSA, crypto.SHA384: x509.SHA384WithRSA, crypto.SHA512: x509.SHA512WithRSA,
		}
	}
	alg, ok := schemes[h]
	if !ok {
		return "", nil
	}
	return signatureSchemeName(alg), nil
}

// pinnedECDSACurves is the curve each ECDSA scheme a caller may pin signs
// with (the JWS pairing, RFC 7518 section 3.4): the scheme names the hash,
// and the curve completes the algorithm the caller checked.
var pinnedECDSACurves = map[string]string{
	signatureSchemeName(x509.ECDSAWithSHA256): elliptic.P256().Params().Name,
	signatureSchemeName(x509.ECDSAWithSHA384): elliptic.P384().Params().Name,
	signatureSchemeName(x509.ECDSAWithSHA512): elliptic.P521().Params().Name,
}

// pinnedKeyFamilies is the public-key family each scheme a caller may pin
// signs with: an RSA scheme with an RSA key, pure Ed25519 with an Ed25519
// key, and an ECDSA scheme with an ECDSA key on the curve pinnedECDSACurves
// names.
var pinnedKeyFamilies = func() map[string]x509.PublicKeyAlgorithm {
	families := map[string]x509.PublicKeyAlgorithm{signatureSchemeName(x509.PureEd25519): x509.Ed25519}
	for _, alg := range []x509.SignatureAlgorithm{
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
	} {
		families[signatureSchemeName(alg)] = x509.RSA
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512} {
		families[signatureSchemeName(alg)] = x509.ECDSA
	}
	return families
}()

// signerKeyName names the key signer holds, by family and, for ECDSA, curve.
func signerKeyName(signer crypto.Signer) (x509.PublicKeyAlgorithm, string) {
	switch pub := signer.Public().(type) {
	case *rsa.PublicKey:
		if pub != nil {
			return x509.RSA, "an RSA key"
		}
	case *ecdsa.PublicKey:
		if pub != nil && pub.Curve != nil {
			return x509.ECDSA, pub.Curve.Params().Name
		}
	case ed25519.PublicKey:
		if len(pub) == ed25519.PublicKeySize {
			return x509.Ed25519, "an Ed25519 key"
		}
	}
	return x509.UnknownPublicKeyAlgorithm, fmt.Sprintf("a %T key", signer.Public())
}

// checkPinnedKey refuses req, with keyversion.ErrVersionConflict, when it
// pins a scheme and the signer that would sign holds a key of another
// family, or for an ECDSA scheme on another curve: the attributes a backend
// lists are read apart from the key its signer resolves, and a key
// recreated under the same name and version signs nothing for a caller
// that checked the old one.
func checkPinnedKey(req *transport.SignRequest, signer crypto.Signer) error {
	if req.SignatureAlgorithm == "" {
		return nil
	}
	pinned := validation.SanitizeForLog(req.SignatureAlgorithm)
	family, got := signerKeyName(signer)
	want, known := pinnedKeyFamilies[req.SignatureAlgorithm]
	switch {
	case !known:
		return &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf("the caller checked scheme %q, which names no key family", pinned)}
	case family != want:
		return &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf("the caller checked scheme %q, the signer holds %s", pinned, got)}
	case want == x509.ECDSA && got != pinnedECDSACurves[req.SignatureAlgorithm]:
		return &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf("the caller checked scheme %q on %s, the signer holds %s", pinned, pinnedECDSACurves[req.SignatureAlgorithm], got)}
	}
	return nil
}

// signWith signs req's data with the key attrs describes in b. See Sign.
func signWith(ctx context.Context, b Backend, attrs *types.KeyAttributes, req *transport.SignRequest) (*transport.SignResponse, error) {
	signer, err := pinnedSigner(ctx, b, attrs, req)
	if err != nil {
		return nil, err
	}
	return signWithSigner(signer, attrs, req)
}

// pinnedSigner resolves the signer of the key attrs describes in b and
// checks it against the scheme req pins (checkPinnedKey).
func pinnedSigner(ctx context.Context, b Backend, attrs *types.KeyAttributes, req *transport.SignRequest) (crypto.Signer, error) {
	signer, err := b.Signer(ctx, attrs)
	if err != nil {
		return nil, wrapOperationError(ErrSigningFailed, "failed to get signer", err)
	}
	if err := checkPinnedKey(req, signer); err != nil {
		return nil, err
	}
	return signer, nil
}

// signHashedMessage signs msg, whose digest under the hash opts names is
// digest. A crypto.MessageSigner (a phone key) hashes the message itself and
// cannot sign a digest, so it gets msg; every other signer gets digest.
func signHashedMessage(signer crypto.Signer, random io.Reader, msg, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if ms, ok := signer.(crypto.MessageSigner); ok {
		return ms.SignMessage(random, msg, opts)
	}
	return signer.Sign(random, digest, opts)
}

// signEd25519Message signs msg with an Ed25519 key. requested is the hash the
// caller named, zero for none. A crypto.MessageSigner (a phone key) is told
// it and refuses one it cannot apply. Every other signer gets
// crypto.Hash(0), and a named hash does not apply: Go's ed25519.PrivateKey
// would read crypto.SHA512 as Ed25519ph, which only pre_hash selects.
func signEd25519Message(signer crypto.Signer, random io.Reader, msg []byte, requested crypto.Hash) ([]byte, error) {
	if ms, ok := signer.(crypto.MessageSigner); ok {
		return ms.SignMessage(random, msg, requested)
	}
	return signer.Sign(random, msg, crypto.Hash(0))
}

// signWithSigner signs req's data with signer, which holds the key attrs
// describes; checkSignerFamily refuses a signer of another family. See Sign.
func signWithSigner(signer crypto.Signer, attrs *types.KeyAttributes, req *transport.SignRequest) (*transport.SignResponse, error) {
	isPSS, err := parseSignaturePadding(req.Padding, attrs.KeyAlgorithm)
	if err != nil {
		return nil, err
	}
	if err := checkSignerFamily(attrs, signer.Public()); err != nil {
		return nil, err
	}

	// Ed25519 uses pure signing (no pre-hashing) unless CK_EDDSA_PARAMS
	// selected the Ed25519ctx or Ed25519ph variant (RFC 8032 Table 73,
	// threaded from CKM_EDDSA via req.PreHash/req.Context).
	if attrs.KeyAlgorithm == x509.Ed25519 {
		if req.DataIsDigest {
			return nil, &ErrValidation{Sentinel: ErrEd25519DigestInput, Detail: "send the message, or set pre_hash for Ed25519ph"}
		}
		if req.PreHash || len(req.Context) > 0 {
			sig, signErr := signEd25519Variant(signer, req.Data, req.PreHash, req.Context)
			if signErr != nil {
				return nil, signErr
			}
			return &transport.SignResponse{
				Signature: sig,
				Algorithm: algorithmString(attrs),
			}, nil
		}
		var requested crypto.Hash
		if _, ok := signer.(crypto.MessageSigner); ok && req.Hash != "" {
			if requested, err = ResolveHash(req.Hash); err != nil {
				return nil, err
			}
		}
		sig, signErr := signEd25519Message(signer, rand.Reader, req.Data, requested)
		if signErr != nil {
			return nil, signingError(signErr)
		}
		return &transport.SignResponse{
			Signature: sig,
			Algorithm: algorithmString(attrs),
		}, nil
	}

	// ML-DSA signs the message itself under the empty context (FIPS 204),
	// an empty message included. A hash the request names does not apply and
	// is not read.
	if isMLDSAKey(attrs, signer.Public()) {
		if req.DataIsDigest {
			return nil, errMLDSADigestInput()
		}
		sig, signErr := signer.Sign(rand.Reader, req.Data, crypto.Hash(0))
		if signErr != nil {
			return nil, wrapOperationError(ErrSigningFailed, "", signErr)
		}
		return &transport.SignResponse{
			Signature: sig,
			Algorithm: algorithmString(attrs),
		}, nil
	}

	// Only Ed25519 (RFC 8032) and ML-DSA sign an empty message; everything
	// else needs data to hash, so an empty payload is a client error rather
	// than a signature over nothing.
	if len(req.Data) == 0 {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "data is required"}
	}

	// For RSA and ECDSA, hash the data first. Hash(0) ("NONE" on the wire)
	// means the caller already built the digest; it is used as-is.
	h, err := ResolveHash(req.Hash)
	if err != nil {
		return nil, err
	}
	if isPSS && h == 0 {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidHashFunction,
			Detail:   "RSA-PSS requires a hash algorithm; hash \"NONE\" is not valid with padding \"pss\"",
		}
	}

	// DataIsDigest separates "which digest" from "apply it". RSASSA-PSS needs
	// the digest's identity for MGF1 and the salt length (RFC 8017 section
	// 9.1) while taking an already-hashed input (PKCS#11 v3.2 section 6.1.15),
	// so naming the hash cannot by itself mean "hash the data".
	digest := req.Data
	hasMessage := h != 0 && !req.DataIsDigest
	if hasMessage {
		hasher := h.New()
		hasher.Write(req.Data)
		digest = hasher.Sum(nil)
	}

	if err := checkSuppliedDigestLength(req.DataIsDigest, h, digest); err != nil {
		return nil, err
	}

	// A caller-built ECDSA digest under "NONE" (PKCS#11 CKM_ECDSA) names no
	// hash. ECDSA needs none to sign it, but a crypto.Signer has to be told
	// one: Go's ecdsa.PrivateKey.Sign refuses crypto.Hash(0) since Go 1.27,
	// and a TPM or PKCS#11 signer derives its signing scheme from the hash.
	// The digest length names the SHA-2 function that produced it.
	if h == 0 && attrs.KeyAlgorithm == x509.ECDSA {
		inferred, ok := ecdsaDigestHashes[len(digest)]
		if !ok {
			return nil, &ErrValidation{
				Sentinel: ErrInvalidHashFunction,
				Detail:   "an ECDSA digest signed under hash \"NONE\" must be 28, 32, 48 or 64 bytes (SHA-224/256/384/512)",
			}
		}
		h = inferred
	}

	// An in-process RSA key signs through crypto/rsa, which under
	// GODEBUG=fips140=only panics on a PKCS#1 v1.5 signature with no named
	// digest rather than returning an error. Refuse first with the typed
	// error. A PKCS#11 or TPM signer is not covered: it builds its own
	// DigestInfo and the check answers nil for it (go-xkms#486).
	if err := types.CheckRawPKCS1v15(signer, h); err != nil {
		return nil, wrapOperationError(ErrSigningFailed, "", err)
	}

	var opts crypto.SignerOpts = h
	if isPSS {
		opts = &rsa.PSSOptions{Hash: h, SaltLength: req.SaltLength}
	}

	var sig []byte
	if hasMessage {
		sig, err = signHashedMessage(signer, rand.Reader, req.Data, digest, opts)
	} else {
		sig, err = signer.Sign(rand.Reader, digest, opts)
	}
	if err != nil {
		return nil, signingError(err)
	}
	if err := checkECDSASignatureEncoding(sig, attrs.KeyAlgorithm, signer.Public()); err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrSigningFailed, Err: err}
	}

	resp := &transport.SignResponse{
		Signature: sig,
		Algorithm: algorithmString(attrs),
	}
	if h != 0 {
		// The digest the signature covers, which a policy may have chosen
		// for an omitted hash: a verifier needs it.
		resp.Hash = h.String()
	}
	return resp, nil
}

// checkSignerFamily refuses, before anything is signed, a signer whose public
// key is of another family than the one attrs list: a backend lists attributes
// apart from the key its signer resolves, and the listed family selects both
// how the data is signed and the algorithm the response names. The refusal is
// keyversion.ErrVersionConflict, as for a pinned scheme (checkPinnedKey).
//
// A key listed as ECDSA needs more, a public key that names its curve order,
// and is refused with ErrSignatureEncoding without one: no reply of that
// signer could pass checkECDSASignatureEncoding. For any other listing, a key
// that names its algorithm (the opaque ML-DSA key of a token) is of the family
// it names; one of a type that names none (nil included) passes, as does every
// key whose attributes list no family.
func checkSignerFamily(attrs *types.KeyAttributes, public crypto.PublicKey) error {
	const familyMLDSA = "ML-DSA"
	listed := attrs.KeyAlgorithm.String()
	switch {
	case isMLDSAKey(attrs, nil):
		listed = familyMLDSA
	case attrs.KeyAlgorithm == x509.ECDSA:
		if _, err := ecdsaCurveOrder(public); err != nil {
			return &ErrOperationWrap{Sentinel: ErrSigningFailed, Err: err}
		}
		return nil
	case attrs.KeyAlgorithm == x509.UnknownPublicKeyAlgorithm:
		return nil
	}

	var held string
	switch pub := public.(type) {
	case *ecdsa.PublicKey:
		held = x509.ECDSA.String()
	case *rsa.PublicKey:
		held = x509.RSA.String()
	case ed25519.PublicKey:
		held = x509.Ed25519.String()
	case *mldsa.PublicKey, mldsaPublicKey:
		held = familyMLDSA
	case interface{ Algorithm() string }:
		if held = pub.Algorithm(); types.QuantumAlgorithm(held).IsSignature() {
			held = familyMLDSA
		}
	default:
		return nil
	}
	if held != listed {
		return &ErrOperationWrap{Sentinel: keyversion.ErrVersionConflict, Detail: fmt.Sprintf("the key is listed as %s, the signer holds an %s key", listed, held)}
	}
	return nil
}

// ecdsaCurveOrder is the order n of the curve public is on. It refuses, with
// ErrSignatureEncoding, a key that is not ECDSA, is nil or names no curve
// order: r and s of a signature by it have no upper bound to be checked
// against.
func ecdsaCurveOrder(public crypto.PublicKey) (*big.Int, error) {
	if pub, ok := public.(*ecdsa.PublicKey); ok && pub != nil && pub.Curve != nil {
		if params := pub.Params(); params != nil && params.N != nil {
			return params.N, nil
		}
	}
	return nil, &ErrOperationWrap{
		Sentinel: ErrSignatureEncoding,
		Detail:   fmt.Sprintf("the signer's public key (%T) names no ECDSA curve order to check r and s against", public),
	}
}

// checkECDSASignatureEncoding refuses an ECDSA signature that is not the DER
// form of Ecdsa-Sig-Value (RFC 3279 section 2.2.3): one SEQUENCE of exactly two
// INTEGERs with nothing after it, r and s each in [1, n-1] for the key's curve.
// It converts nothing: a raw r || s names no encoding of its own, so a backend
// whose device answers that way converts it in its own signer. A signature is
// ECDSA when alg or the type of public says so; one whose public key names no
// curve order is refused (ecdsaCurveOrder), and any other signature passes.
func checkECDSASignatureEncoding(sig []byte, alg x509.PublicKeyAlgorithm, public crypto.PublicKey) error {
	if _, isECDSA := public.(*ecdsa.PublicKey); !isECDSA && alg != x509.ECDSA {
		return nil
	}
	n, err := ecdsaCurveOrder(public)
	if err != nil {
		return err
	}

	var inner cryptobyte.String
	input := cryptobyte.String(sig)
	r, s := new(big.Int), new(big.Int)
	if !input.ReadASN1(&inner, cryptobyte_asn1.SEQUENCE) || !input.Empty() ||
		!inner.ReadASN1Integer(r) || !inner.ReadASN1Integer(s) || !inner.Empty() {
		return &ErrOperationWrap{
			Sentinel: ErrSignatureEncoding,
			Detail:   fmt.Sprintf("the backend's %d-byte reply is not a SEQUENCE of r and s", len(sig)),
		}
	}
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(n) >= 0 || s.Cmp(n) >= 0 {
		return &ErrOperationWrap{Sentinel: ErrSignatureEncoding, Detail: "r or s is outside [1, n-1]"}
	}
	return nil
}

// signEd25519Variant signs message under the Ed25519ctx or Ed25519ph
// variant (RFC 8032 Table 73) selected by preHash/context.
//
// Go's crypto/ed25519 implements both variants directly through
// ed25519.Options: Hash: crypto.SHA512 selects Ed25519ph, and a non-empty
// Context alone (Hash zero) selects Ed25519ctx. PKCS#11's CKM_EDDSA passes
// the original, unhashed message to C_Sign even for the pre-hashed variant
// (v3.2 section 6.3.14 Table 74: "Input length: any"), so Ed25519ph's own
// SHA-512 pre-hash step is performed here before signing.
//
// Only a raw ed25519.PrivateKey signer can honor these variants: Go's
// ed25519.PrivateKey.Sign is the implementation that understands
// *ed25519.Options, and no other crypto.Signer backing an Ed25519 key in
// this codebase (HSM, TPM, cloud KMS) is known to. A backend that cannot
// prove it supports the requested variant is refused outright rather than
// silently signing under plain Ed25519, which would return CKR_OK for a
// signature the caller did not ask for.
func signEd25519Variant(signer crypto.Signer, message []byte, preHash bool, context []byte) ([]byte, error) {
	edKey, ok := signer.(ed25519.PrivateKey)
	if !ok {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidSignatureScheme,
			Detail:   "this backend does not support EdDSA context data or the pre-hashed (Ed25519ph) variant",
		}
	}

	opts := &ed25519.Options{Context: string(context)}
	if preHash {
		digest := sha512.Sum512(message)
		message = digest[:]
		opts.Hash = crypto.SHA512
	}

	sig, err := edKey.Sign(rand.Reader, message, opts)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrSigningFailed, Err: err}
	}
	return sig, nil
}

// verifyEd25519Variant verifies a signature produced under the Ed25519ctx
// or Ed25519ph variant. Unlike signing, verification only needs the public
// key, so every backend can honor it uniformly. See signEd25519Variant for
// why Ed25519ph re-hashes message here.
func verifyEd25519Variant(pub ed25519.PublicKey, message, signature []byte, preHash bool, context []byte) bool {
	opts := &ed25519.Options{Context: string(context)}
	if preHash {
		digest := sha512.Sum512(message)
		message = digest[:]
		opts.Hash = crypto.SHA512
	}
	return ed25519.VerifyWithOptions(pub, message, signature, opts) == nil
}

// Verify verifies a signature against data using the specified key.
// For Ed25519 keys, pure verification is used (no pre-hashing).
// For RSA keys, PKCS#1 v1.5 verification is used unless the request selects
// RSA-PSS. For ECDSA keys, ASN.1 verification is used.
// The data is hashed with the specified hash algorithm before verification,
// unless the request's Hash is the "NONE" sentinel or DataIsDigest is set, in
// which case the caller-supplied bytes are verified directly (PKCS#11's raw
// CKM_RSA_PKCS and CKM_RSA_PKCS_PSS contracts respectively).
//
// A request naming KeyVersion verifies with that version, which must be
// enabled. Without one, every enabled version is tried, newest first: a
// signature check is a public-key operation, and a false accept under the
// wrong key is cryptographically negligible. KeyVersion in the response names
// the version the signature verified under.
// Implements the CryptoServicer interface.
func (s *XKMSService) Verify(ctx context.Context, req *transport.VerifyRequest) (resp *transport.VerifyResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpVerify, metricsBackend, start, err) }()

	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil verify request"}
	}

	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	// A call the policies refuse for every version is refused before
	// admission, so it counts no use and spends none of MaxUsageCount.
	if err := s.verifyRefusal(ctx, k, req); err != nil {
		return nil, err
	}
	// The audit event names the version that verified the signature; a
	// signature no version verifies records every version tried. A named
	// version is judged again inside the decision, so one the policies
	// refuse by then is an audited denial that charges no use.
	var refused error
	use := keyUse{requested: req.KeyVersion, trial: true, check: func(keyVersion) error { return s.verifyRefusal(ctx, k, req) }}
	err = s.admitKeyRun(ctx, k, keypolicy.OpVerify, use, func() (string, error) {
		versions, err := k.trialVersions(req.KeyVersion)
		if err != nil {
			return "", err
		}
		var first *transport.VerifyResponse
		var checked []uint32
		for _, v := range versions {
			// Each version is judged by the public key it verifies with. A
			// version the policies refuse is not tried, so a signature by a
			// permitted version still verifies; the call fails with the
			// refusal only when no version is permitted.
			pubKey, err := verificationKey(ctx, k.backend, v.attrs)
			if err != nil {
				return keyVersionList(checked...), err
			}
			for _, hash := range s.verifyHashes(ctx, k.backend, v.attrs, pubKey, req) {
				tried := withVerifyHash(req, hash)
				if err := s.permitVerifyKey(ctx, v.attrs, pubKey, verifySignatureRequest(tried)); err != nil {
					if !isPolicyRefusal(err) {
						return keyVersionList(checked...), err
					}
					if refused == nil {
						refused = err
					}
					continue
				}
				checked = append(checked, v.number)
				result, err := verifyWith(k.backend, v.attrs, pubKey, tried)
				if err != nil {
					return keyVersionList(checked...), err
				}
				if result.Valid {
					result.KeyVersion = v.number
					resp = result
					return keyVersionList(v.number), nil
				}
				// The policy default an omitted hash also tries
				// (verifyHashes) answers only when it verifies: a signature
				// it does not verify keeps the answer of the request's own
				// hash, a refusal included.
				if first == nil && hash == req.Hash {
					first = result
				}
			}
		}
		if len(checked) == 0 && refused != nil {
			// The policies refused every version: nothing was tried.
			return "", refused
		}
		resp = first
		return keyVersionList(checked...), nil
	})
	if err != nil {
		return nil, err
	}
	if resp == nil && refused != nil {
		return nil, refused
	}
	return resp, nil
}

// verifyRefusal returns the policy refusal of a Verify call the caller's
// policies refuse for every version and hash it would try, judged as
// Verify judges them, before the call is admitted and a use counted. It is
// nil when some trial is permitted, when the policies do not govern the
// call, and on any error that is not a refusal, which Verify reports after
// admission as it always has.
func (s *XKMSService) verifyRefusal(ctx context.Context, k *versionedKey, req *transport.VerifyRequest) error {
	operator, tenant, err := s.enforcedCryptoPolicies(ctx)
	if err != nil || !cryptoagility.ListsUse(cryptoagility.UseKeyServiceSignature, operator, tenant) {
		return nil
	}
	versions, err := k.trialVersions(req.KeyVersion)
	if err != nil {
		return nil
	}
	var refused error
	for _, v := range versions {
		pubKey, err := verificationKey(ctx, k.backend, v.attrs)
		if err != nil {
			return nil
		}
		for _, hash := range s.verifyHashes(ctx, k.backend, v.attrs, pubKey, req) {
			err := s.permitVerifyKey(ctx, v.attrs, pubKey, verifySignatureRequest(withVerifyHash(req, hash)))
			if err == nil || !isPolicyRefusal(err) {
				return nil
			}
			if refused == nil {
				refused = err
			}
		}
	}
	return refused
}

// withVerifyHash is req tried under hash; req itself when it names hash.
func withVerifyHash(req *transport.VerifyRequest, hash string) *transport.VerifyRequest {
	if hash == req.Hash {
		return req
	}
	tried := *req
	tried.Hash = hash
	return &tried
}

// verifySignatureRequest is the signature a verify request names, as the
// policy judges it.
func verifySignatureRequest(req *transport.VerifyRequest) signatureRequest {
	return signatureRequest{hash: req.Hash, padding: req.Padding, data: req.Data, variant: req.PreHash || len(req.Context) > 0}
}

// verificationKey returns the public key of the key attrs describes in b.
func verificationKey(ctx context.Context, b Backend, attrs *types.KeyAttributes) (crypto.PublicKey, error) {
	privKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrVerificationFailed, Detail: "failed to get key", Err: err}
	}
	keySigner, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, &ErrOperationWrap{Sentinel: ErrVerificationFailed, Detail: "key does not implement crypto.Signer"}
	}
	return keySigner.Public(), nil
}

// verifyWith verifies req's signature with pubKey, the public key of the key
// attrs describes in b. See Verify.
func verifyWith(b Backend, attrs *types.KeyAttributes, pubKey crypto.PublicKey, req *transport.VerifyRequest) (*transport.VerifyResponse, error) {
	isPSS, err := parseSignaturePadding(req.Padding, attrs.KeyAlgorithm)
	if err != nil {
		return nil, err
	}

	// Ed25519 uses pure verification (no pre-hashing) unless CK_EDDSA_PARAMS
	// selected the Ed25519ctx or Ed25519ph variant. See the matching
	// comment in Sign.
	if attrs.KeyAlgorithm == x509.Ed25519 {
		edPub, edOK := pubKey.(ed25519.PublicKey)
		if !edOK {
			return nil, &ErrOperationWrap{Sentinel: ErrVerificationFailed, Detail: "invalid Ed25519 public key type"}
		}
		if req.DataIsDigest {
			return nil, &ErrValidation{Sentinel: ErrEd25519DigestInput, Detail: "send the message, or set pre_hash for Ed25519ph"}
		}
		if req.PreHash || len(req.Context) > 0 {
			valid := verifyEd25519Variant(edPub, req.Data, req.Signature, req.PreHash, req.Context)
			return &transport.VerifyResponse{Valid: valid}, nil
		}
		valid := ed25519.Verify(edPub, req.Data, req.Signature)
		return &transport.VerifyResponse{Valid: valid}, nil
	}

	// An ML-DSA signature covers the message itself, an empty one included.
	// See the matching comment in Sign.
	if isMLDSAKey(attrs, pubKey) {
		if req.DataIsDigest {
			return nil, errMLDSADigestInput()
		}
		return verifyMLDSA(b, attrs, pubKey, req.Data, req.Signature)
	}

	// Only Ed25519 and ML-DSA verify over an empty message; everything else
	// needs data to hash.
	if len(req.Data) == 0 {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "data is required"}
	}

	// Hash the data for RSA/ECDSA verification. Hash(0) ("NONE" on the wire)
	// means the caller already built the digest; it is used as-is.
	h, err := ResolveHash(req.Hash)
	if err != nil {
		return nil, err
	}
	if isPSS && h == 0 {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidHashFunction,
			Detail:   "RSA-PSS requires a hash algorithm; hash \"NONE\" is not valid with padding \"pss\"",
		}
	}

	// DataIsDigest means Data is already the digest; Hash still names which
	// digest produced it, which RSASSA-PSS needs for MGF1 and the salt
	// length. See the matching comment in Sign.
	digest := req.Data
	if h != 0 && !req.DataIsDigest {
		hasher := h.New()
		hasher.Write(req.Data)
		digest = hasher.Sum(nil)
	}

	if err := checkSuppliedDigestLength(req.DataIsDigest, h, digest); err != nil {
		return nil, err
	}

	switch pub := pubKey.(type) {
	case *rsa.PublicKey:
		// rsa.VerifyPKCS1v15 has the same fips140=only panic as the signing
		// side, and verification always runs in this process. The regime
		// withholding the operation is an error, not a false verdict: a
		// Valid=false answer would claim the signature was checked.
		if err := types.CheckRawPKCS1v15(pub, h); err != nil {
			return nil, &ErrOperationWrap{Sentinel: ErrVerificationFailed, Err: err}
		}
		var verifyErr error
		if isPSS {
			verifyErr = rsa.VerifyPSS(pub, h, digest, req.Signature, &rsa.PSSOptions{Hash: h, SaltLength: req.SaltLength})
		} else {
			verifyErr = rsa.VerifyPKCS1v15(pub, h, digest, req.Signature)
		}
		if verifyErr != nil {
			return &transport.VerifyResponse{
				Valid:   false,
				Message: verifyErr.Error(),
			}, nil
		}
		return &transport.VerifyResponse{Valid: true}, nil

	case *ecdsa.PublicKey:
		valid := ecdsa.VerifyASN1(pub, digest, req.Signature)
		return &transport.VerifyResponse{Valid: valid}, nil

	default:
		return verifyInBackend(b, attrs, pubKey, digest, req.Signature)
	}
}

// verifyMLDSA verifies signature over message under the empty context, for
// XKMSService.Verify and the package-level Verify alike.
//
// A backend that verifies decides, also for a key whose public half it
// exports: a token may refuse verification with the key, and that refusal has
// to be reported. With a backend that has no Verify the signature is checked
// here, against the public key its signer returned.
func verifyMLDSA(b Backend, attrs *types.KeyAttributes, pubKey crypto.PublicKey, message, signature []byte) (*transport.VerifyResponse, error) {
	if _, ok := b.KeyProvider().(backendVerifier); ok {
		return verifyInBackend(b, attrs, pubKey, message, signature)
	}
	mpk, err := exportedMLDSAKey(pubKey)
	if err != nil {
		return nil, err
	}
	if mpk == nil {
		return verifyInBackend(b, attrs, pubKey, message, signature)
	}
	valid := mldsa.Verify(mpk, message, signature, nil) == nil
	return &transport.VerifyResponse{Valid: valid}, nil
}

// exportedMLDSAKey returns pubKey as a crypto/mldsa key, and nil for a key that
// is not one and has no way to give one. A key that has a way and fails is an
// error: a token's handle fails when the token no longer holds that key.
func exportedMLDSAKey(pubKey crypto.PublicKey) (*mldsa.PublicKey, error) {
	switch pub := pubKey.(type) {
	case *mldsa.PublicKey:
		return pub, nil
	case mldsaPublicKey:
		mpk, err := pub.MLDSA()
		if err != nil {
			return nil, &ErrOperationWrap{Sentinel: ErrVerificationFailed, Detail: "invalid ML-DSA public key", Err: err}
		}
		return mpk, nil
	}
	return nil, nil
}

// verifyInBackend has b check signature over input (a digest, or an ML-DSA
// message) for a key whose public half pubKey is opaque, such as a PKCS#11
// token's ML-DSA object handle, against the same version's key.
//
// Only a check the backend completed and found wrong
// (backend.ErrSignatureInvalid) is a Valid=false verdict; a device, session
// or network fault is an error, so an outage is never reported as a checked
// signature.
//
// b looks its key up again by attrs, and may find one that replaced the key
// pubKey came from. A signature b accepts is therefore checked with pubKey as
// well, and is valid only when both accept it. A pubKey that is not an ML-DSA
// key and has no MLDSA method cannot be checked here: for such a handle the
// answer is the one of the key b holds at the time of the check, and a
// replacement between the two is not noticed.
func verifyInBackend(b Backend, attrs *types.KeyAttributes, pubKey crypto.PublicKey, input, signature []byte) (*transport.VerifyResponse, error) {
	v, ok := b.KeyProvider().(backendVerifier)
	if !ok {
		return nil, &ErrOperationWrap{
			Sentinel: ErrVerificationFailed,
			Detail:   fmt.Sprintf("unsupported public key type %T", pubKey),
		}
	}
	if err := v.Verify(attrs, input, signature); err != nil {
		if errors.Is(err, backend.ErrSignatureInvalid) {
			return &transport.VerifyResponse{Valid: false, Message: err.Error()}, nil
		}
		return nil, &ErrOperationWrap{Sentinel: ErrVerificationFailed, Detail: "backend verification did not complete", Err: err}
	}
	selected, err := exportedMLDSAKey(pubKey)
	if err != nil {
		return nil, err
	}
	if selected != nil && mldsa.Verify(selected, input, signature, nil) != nil {
		return &transport.VerifyResponse{Valid: false, Message: "the signature is not one of the selected key"}, nil
	}
	return &transport.VerifyResponse{Valid: true}, nil
}

// backendVerifier is a backend that checks a signature with the key attrs
// describes itself, as a PKCS#11 token does for a key whose public half it
// does not export. A signature the check finds wrong is an error marked
// backend.ErrSignatureInvalid (backend.RejectSignature); any other error is
// a fault.
type backendVerifier interface {
	Verify(attrs *types.KeyAttributes, digest, signature []byte) error
}

// mldsaPublicKey is an ML-DSA public key a backend's signer returns
// (quantum.MLDSAPublicKey), as a crypto/mldsa key.
type mldsaPublicKey interface {
	MLDSA() (*mldsa.PublicKey, error)
}

// isMLDSAKey reports whether the key attrs describes, whose public key is
// pub, is an ML-DSA key. The attributes answer for a key whose public half is
// an opaque handle; the public key answers for attributes read from a key ID
// string, which carry no quantum algorithm.
func isMLDSAKey(attrs *types.KeyAttributes, pub crypto.PublicKey) bool {
	if q := attrs.QuantumAttributes; q != nil && q.Algorithm.IsSignature() {
		return true
	}
	switch pub.(type) {
	case *mldsa.PublicKey, mldsaPublicKey:
		return true
	}
	return false
}

// errMLDSADigestInput refuses a request that hands an ML-DSA key a digest.
func errMLDSADigestInput() error {
	return &ErrValidation{Sentinel: ErrInvalidHashFunction, Detail: "an ML-DSA key signs the message, not a digest of it: send the message"}
}

// Encrypt encrypts plaintext using the specified key.
// For symmetric keys, uses the SymmetricKeyProvider interface.
// For asymmetric (RSA) keys, falls back to PKCS#1 v1.5 encryption with the
// key's public half -- the counterpart of Decrypt's own PKCS#1 v1.5 default.
// RSA-OAEP has a selectable digest and is served by the dedicated
// EncryptAsym RPC instead, since EncryptRequest carries no padding/digest
// field for OAEP's hash algorithm to travel in on.
//
// The key's current version encrypts, and KeyVersion reports it; the
// ciphertext stays in its standard format. A caller keeps KeyVersion to
// decrypt AES-CBC and RSA PKCS#1 v1.5 ciphertext once the key is rotated.
// Implements the CryptoServicer interface.
func (s *XKMSService) Encrypt(ctx context.Context, req *transport.EncryptRequest) (resp *transport.EncryptResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpEncrypt, metricsBackend, start, err) }()

	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil encrypt request"}
	}

	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	// An encryption with an AEAD key is metered as an AEAD invocation unless
	// it requests one of the unauthenticated modes (ECB, CBC, CBC-PAD). The
	// mode is read from the request alone, so no backend lookup can fail
	// open here, and no backend has to declare which modes it honours. A
	// backend that ignores Mode (Vault Transit, cloud KMS) runs its AEAD
	// anyway, so an unauthenticated request is refused up front once the
	// safety limits are exhausted (meterCheck), and when its output carries
	// a nonce or tag it is charged as the AEAD invocation it was (meterLate);
	// should that charge be refused, the ciphertext is withheld, so no AEAD
	// ciphertext leaves unmetered.
	mode := encryptMeter(k, req.Mode)
	// The policy judges the version that encrypts: the current one, judged
	// again under the record's lock on the version admission settles on,
	// which is the version read below.
	permit := s.storedSecretCheck(ctx, req.Mode)
	// Only a policy refusal is final here: any other failure (a current
	// version with no material) is decided, and audited, by admission.
	if err := permit(k); isPolicyRefusal(err) {
		return nil, err
	}
	if testHookEncryptBeforeAdmit != nil {
		testHookEncryptBeforeAdmit()
	}
	if err := s.meterKeyUseChecked(ctx, k, keypolicy.OpEncrypt, mode, 0, permit, uint64(len(req.Plaintext))); err != nil {
		return nil, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, err
	}
	resp, err = encryptVersion(ctx, k.backend, cur, req)
	if err != nil {
		return nil, err
	}
	if mode == meterCheck && (len(resp.Nonce) > 0 || len(resp.Tag) > 0) {
		if err := s.meterLateAt(ctx, k, keypolicy.OpEncrypt, cur.number, uint64(len(req.Plaintext))); err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// nonAEADMode reports whether mode names one of the unauthenticated cipher
// modes. Every other mode, the empty default included, is metered as AEAD.
// encryptMeter is the metering of an encryption under k in cipherMode: an
// AEAD key's encryption is a full AEAD invocation, unless it requests an
// unauthenticated mode, which is checked up front and charged late when
// its output shows the backend ran its AEAD anyway.
func encryptMeter(k *versionedKey, cipherMode string) meterMode {
	if !aeadKey(k) {
		return meterNone
	}
	if nonAEADMode(cipherMode) {
		return meterCheck
	}
	return meterFull
}

func nonAEADMode(mode string) bool {
	switch types.CipherMode(strings.ToLower(mode)) {
	case types.CipherModeECB, types.CipherModeCBC, types.CipherModeCBCPad:
		return true
	}
	return false
}

// encryptVersion encrypts req with one key version and reports that version.
func encryptVersion(ctx context.Context, b Backend, v keyVersion, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	resp, err := encryptWith(ctx, b, v.attrs, req)
	if err != nil {
		return nil, err
	}
	resp.KeyVersion = v.number
	return resp, nil
}

// encryptWith encrypts req's plaintext with the key attrs describes in b. See
// Encrypt.
func encryptWith(ctx context.Context, b Backend, attrs *types.KeyAttributes, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	if symBackend, ok := b.KeyProvider().(types.SymmetricKeyProvider); ok {
		encrypter, err := symBackend.SymmetricEncrypter(ctx, attrs)
		if err == nil {
			// Mode/IV match the REST and QUIC handlers' own conversion
			// (rest.EncryptHandler, quic.handleEncrypt) exactly: an empty Mode
			// selects the key's native AEAD default, and an unrecognized Mode
			// string is left for SymmetricEncrypter.Encrypt to reject as a typed
			// error rather than silently running the default cipher.
			mode := types.CipherMode(strings.ToLower(req.Mode))

			// The (key, nonce) pair is claimed inside encrypter.Encrypt
			// itself, atomically, against the shared aead.KeyNonceGuard --
			// see backend.ClaimAEADNonce/ClaimGeneratedAEADNonce
			// (go-xkms#1201). That is the one and only claim: this call is
			// the lowest layer common to a request that arrives through
			// XKMSService and one that reaches a Backend directly (sdk/go,
			// xkey), so claiming here too would claim the same pair twice
			// for this path and refuse the first request as a false reuse.
			encrypted, err := encrypter.Encrypt(req.Plaintext, &types.EncryptOptions{
				AdditionalData: req.AdditionalData,
				Nonce:          req.Nonce,
				Mode:           mode,
				IV:             req.IV,
				TagSize:        req.TagSize,
			})
			if err != nil {
				return nil, wrapOperationError(ErrEncryptionFailed, "", err)
			}
			return &transport.EncryptResponse{
				Ciphertext:   encrypted.Ciphertext,
				Nonce:        encrypted.Nonce,
				Tag:          encrypted.Tag,
				IV:           encrypted.IV,
				GCMNonceMode: string(encrypted.GCMNonceMode),
			}, nil
		}
	}

	// Fall back to asymmetric (RSA) encryption. This is what lets a key
	// wrapped under an RSA KEK actually work: C_WrapKey's local-fallback
	// path (module.WrapKey, when the target key has no backend KeyID) drives
	// this same RPC for CKM_RSA_PKCS, and previously had no branch to reach
	// here at all -- every asymmetric-KEK wrap failed with "backend does not
	// support symmetric encryption" regardless of the key it was given.
	//
	rsaPub, err := asymEncrypterKey(ctx, b, attrs)
	if err != nil {
		return nil, err
	}

	// PKCS#1 v1.5 encryption authenticates nothing and its conformance check
	// is the Bleichenbacher/Marvin decryption oracle (RFC 8017 section
	// 7.2.2) -- the same reasoning servicer_wrapkey.go gates
	// types.WrapRSAPKCS1v15 on, and the same reasoning Decrypt's asymmetric
	// fallback (asymDecrypterOpts) gates its own PKCS#1 v1.5 default on. This
	// RPC has no wrap/unwrap algorithm parameter to dispatch
	// resolveWrapMechanism on, so the process-wide policy accessor is read
	// directly: one operator setting, crypto.allow_legacy_key_wrap, governs
	// every PKCS#1 v1.5 construction this service performs. EncryptAsym
	// (RSA-OAEP) is the unconditionally available replacement and requires no
	// configuration change.
	//
	// Checked after asymEncrypterKey resolves an RSA key, not before: a
	// caller whose key cannot even reach this construction (not RSA, no
	// crypto.Signer) should see that error, not a policy refusal for a
	// construction that was never going to run anyway.
	if !types.AllowLegacyKeyWrap() {
		return nil, legacyRSAPKCS1v15Refusal(
			"Encrypt's asymmetric fallback",
			"Use EncryptAsym (RSA-OAEP) instead")
	}

	ciphertext, err := rsa.EncryptPKCS1v15(rand.Reader, rsaPub, req.Plaintext) //nolint:staticcheck // SA1019: CKM_RSA_PKCS is PKCS#1 v1.5 by definition; gated on crypto.allow_legacy_key_wrap
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Err: err}
	}

	return &transport.EncryptResponse{Ciphertext: ciphertext}, nil
}

// asymEncrypterKey resolves the RSA public key to encrypt under for the
// asymmetric Encrypt fallback. Mirrors how Verify and EncryptAsym both
// resolve a key's public half: GetKey plus a crypto.Signer assertion, since
// crypto.PrivateKey carries no Public() method of its own.
func asymEncrypterKey(ctx context.Context, b Backend, attrs *types.KeyAttributes) (*rsa.PublicKey, error) {
	privKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "failed to get key", Err: err}
	}

	keySigner, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "key does not implement crypto.Signer"}
	}

	rsaPub, ok := keySigner.Public().(*rsa.PublicKey)
	if !ok {
		return nil, &ErrOperationWrap{
			Sentinel: ErrEncryptionFailed,
			Detail:   "backend does not support symmetric encryption and key is not RSA",
		}
	}

	return rsaPub, nil
}

// legacyRSAPKCS1v15Refusal builds the policy refusal every RSA PKCS#1 v1.5
// construction in this service reports when crypto.allow_legacy_key_wrap is
// unset. Encrypt's asymmetric fallback and Decrypt's asymmetric fallback
// (asymDecrypterOpts) both call it, so the sentinel, the reason and the
// setting name cannot drift apart between the two halves of the operation --
// they previously had: Encrypt refused PKCS#1 v1.5 by default while Decrypt
// performed it unconditionally, which is the gap go-xkms#1283 closes.
//
// what names the construction being refused ("Encrypt's asymmetric
// fallback", "Decrypt's asymmetric fallback"); alternative names the
// unconditionally available replacement and how to reach it.
func legacyRSAPKCS1v15Refusal(what, alternative string) error {
	reason, _ := types.LegacyKeyWrapReason(types.WrapRSAPKCS1v15)
	return &ErrValidation{
		Sentinel: ErrLegacyWrapDisabled,
		Detail: what + " (PKCS#1 v1.5) is refused: " + reason +
			". " + alternative + ", or set crypto.allow_legacy_key_wrap=true to re-admit it" +
			" (ignored in FIPS mode, where the validated module's approved mechanism set applies)",
	}
}

// Decrypt decrypts ciphertext using the specified key.
// For symmetric keys, uses the SymmetricKeyProvider interface.
// For asymmetric keys, uses the crypto.Decrypter interface.
//
// A request naming KeyVersion decrypts with that version, which must be
// enabled. Without one the version is chosen per ciphertext kind (see
// decryptionAuthenticated): AEAD and RSA-OAEP ciphertext tries every enabled
// version, newest first; AES-CBC and RSA PKCS#1 v1.5 ciphertext uses the one
// enabled version, and with more than one is refused with
// *keyversion.KeyVersionRequiredError. KeyVersion in the response names the
// version that decrypted.
// Implements the CryptoServicer interface.
func (s *XKMSService) Decrypt(ctx context.Context, req *transport.DecryptRequest) (resp *transport.DecryptResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpDecrypt, metricsBackend, start, err) }()

	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil decrypt request"}
	}

	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	// Each version is judged by its own AEAD: one the policies now refuse
	// is not tried, and the call is refused when they refuse every one.
	if err := s.permitSomeDecryptVersion(ctx, k, req.Mode); err != nil {
		return nil, err
	}
	// An unauthenticated decrypt naming no version takes the key's one
	// enabled version; that version is resolved inside the decision, so a
	// key with several enabled versions is an audited denial.
	authenticated := decryptionAuthenticated(k.representative(), req)
	// The one version of a call that is no trial is judged inside the
	// decision: a refused one is an audited denial that charges no use.
	permit := s.permitDecryptVersion(ctx, req.Mode)
	use := keyUse{requested: req.KeyVersion, trial: authenticated, single: !authenticated, check: permit}
	err = s.admitKeyRun(ctx, k, keypolicy.OpDecrypt, use, func() (string, error) {
		opened, err := decryptVersioned(ctx, k, req, permit)
		if err != nil {
			return "", err
		}
		resp = opened
		return keyVersionList(opened.KeyVersion), nil
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// decryptVersioned decrypts req with the resolved key's selected versions
// that permit allows (permittedVersions) and reports the version that
// succeeded.
func decryptVersioned(ctx context.Context, k *versionedKey, req *transport.DecryptRequest, permit func(keyVersion) error) (*transport.DecryptResponse, error) {
	versions, err := k.selectVersions(req.KeyVersion, decryptionAuthenticated(k.representative(), req))
	if err != nil {
		return nil, err
	}
	if versions, err = permittedVersions(versions, permit); err != nil {
		return nil, err
	}

	resp, n, err := firstSuccess(versions, func(v keyVersion) (*transport.DecryptResponse, error) {
		return decryptWith(ctx, k.backend, v.attrs, req)
	})
	if err != nil {
		return nil, err
	}
	resp.KeyVersion = n
	return resp, nil
}

// decryptionAuthenticated reports whether a wrong key reliably fails the
// decryption req asks for, so each enabled version may be tried in turn: an
// AEAD ciphertext (its tag) or an RSA-OAEP one (its padding check). AES-CBC
// and RSA PKCS#1 v1.5 ciphertext authenticate nothing -- a wrong key decrypts
// to garbage or passes the padding check by chance, and trying keys one
// after another is a padding oracle -- so they need the one version the
// caller names. Only the mode or padding's name is read here; decryptWith
// validates it, so a refused padding is still reported as itself.
func decryptionAuthenticated(attrs *types.KeyAttributes, req *transport.DecryptRequest) bool {
	if attrs.IsSymmetric() {
		switch types.CipherMode(strings.ToLower(req.Mode)) {
		case types.CipherModeCBC, types.CipherModeCBCPad:
			return false
		default:
			return true
		}
	}
	return strings.EqualFold(req.Padding, "oaep")
}

// decryptWith decrypts req's ciphertext with the key attrs describes in b.
// See Decrypt.
func decryptWith(ctx context.Context, b Backend, attrs *types.KeyAttributes, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	// Try symmetric decryption first. IV travels on the ciphertext bundle
	// (types.EncryptedData) and Mode on the options, matching the REST and
	// QUIC handlers' own conversion (rest.DecryptHandler, quic.handleDecrypt)
	// exactly. An unrecognized Mode string is left for
	// SymmetricEncrypter.Decrypt to reject as a typed error rather than
	// silently running the default cipher against it.
	if symBackend, ok := b.KeyProvider().(types.SymmetricKeyProvider); ok {
		encrypter, symErr := symBackend.SymmetricEncrypter(ctx, attrs)
		if symErr == nil {
			plaintext, decErr := encrypter.Decrypt(&types.EncryptedData{
				Ciphertext:   req.Ciphertext,
				Nonce:        req.Nonce,
				Tag:          req.Tag,
				IV:           req.IV,
				GCMNonceMode: types.GCMNonceMode(req.GCMNonceMode),
			}, &types.DecryptOptions{
				AdditionalData: req.AdditionalData,
				Mode:           types.CipherMode(strings.ToLower(req.Mode)),
				TagSize:        req.TagSize,
			})
			if decErr != nil {
				return nil, wrapOperationError(ErrDecryptionFailed, "", decErr)
			}
			return &transport.DecryptResponse{Plaintext: plaintext}, nil
		}
	}

	// Fall back to asymmetric decryption
	decrypter, err := b.Decrypter(ctx, attrs)
	if err != nil {
		return nil, wrapOperationError(ErrDecryptionFailed, "failed to get decrypter", err)
	}

	// The padding has to be stated: passing nil opts means PKCS#1 v1.5, so an
	// OAEP ciphertext decrypted without options fails with a generic error that
	// looks like corruption rather than a padding mismatch.
	opts, err := asymDecrypterOpts(req)
	if err != nil {
		return nil, err
	}

	plaintext, err := decrypter.Decrypt(rand.Reader, req.Ciphertext, opts)
	if err != nil {
		return nil, wrapAsymDecryptError(attrs, err)
	}

	return &transport.DecryptResponse{Plaintext: plaintext}, nil
}

// wrapAsymDecryptError classifies a crypto.Decrypter failure from Decrypt's
// asymmetric fallback. A backend capability refusal (isBackendCapabilityRefusal
// -- a TPM2 raw-decrypt refusal on a sign-only key, for instance) keeps its
// own diagnostic text under ErrOperationNotSupported exactly as
// wrapOperationError reports it elsewhere in this file: that text names a
// static capability boundary, not a property of the ciphertext, so revealing
// it teaches a caller nothing about the plaintext.
//
// Every other failure is reported as the one uniform ErrDecryptionFailed,
// discarding the underlying cause entirely. RFC 8017 section 7.2.2 (PKCS#1
// v1.5) and section 7.1.2 (OAEP, Manger's attack) both require that an
// implementation not reveal which check inside the decryption step failed,
// because a distinguishable failure is the conformance oracle the
// Bleichenbacher/Marvin and Manger attacks need. Decrypt is reachable over
// every transport with a caller-designated key and a caller-supplied
// ciphertext, exactly like C_UnwrapKey, so it withholds the same detail
// servicer_wrapkey.go's ErrUnwrapCiphertextRejected already withholds for
// unwrap: a PKCS#11 token's or a cloud KMS's own diagnostic text about why a
// ciphertext was refused never reaches the caller.
func wrapAsymDecryptError(attrs *types.KeyAttributes, err error) error {
	if isBackendCapabilityRefusal(err) {
		return &ErrOperationWrap{Sentinel: ErrOperationNotSupported, Err: err}
	}
	return &ErrKeyOperation{Operation: "decrypt", KeyID: attrs.CN, Err: ErrDecryptionFailed}
}

// asymDecrypterOpts builds the crypto.DecrypterOpts for an asymmetric decrypt.
// It returns nil for PKCS#1 v1.5, which is the default when no padding is
// named -- and, like every PKCS#1 v1.5 construction in this service, that
// default is refused unless crypto.allow_legacy_key_wrap is set
// (types.AllowLegacyKeyWrap). PKCS#1 v1.5 decryption's own conformance check
// is the Bleichenbacher/Marvin decryption oracle (RFC 8017 section 7.2.2),
// the same construction Encrypt's asymmetric fallback gates and
// servicer_wrapkey.go's resolveWrapMechanism gates for types.WrapRSAPKCS1v15;
// this was the one PKCS#1 v1.5 construction in the service that ran
// unconditionally (go-xkms#1283).
//
// The unnamed-padding default is otherwise unchanged and deliberate: Encrypt's
// asymmetric fallback has exactly one construction (PKCS#1 v1.5, no padding
// parameter of its own), so a Decrypt that defaulted an unnamed padding to
// OAEP could never read back what Encrypt produced. An unnamed padding still
// means PKCS#1 v1.5 -- it is simply refused, like every other PKCS#1 v1.5
// construction, until the operator opts in. A caller who wants OAEP names it
// explicitly (Padding: "oaep"), which EncryptAsym requires unconditionally on
// its side of the same round trip.
//
// The OAEP digest is resolved through ResolveOAEPHash, the same gate
// EncryptAsym uses, so the two halves of the operation agree on both the
// default and the refusal. They previously did not: encrypt refused SHA-1 and
// defaulted an unnamed digest to SHA-256, while decrypt accepted SHA-1 and
// defaulted to it. A ciphertext this service produced under its own default
// therefore could not be decrypted by it, and a caller could reach SHA-1 OAEP
// through the decrypt half of an operation the encrypt half forbids.
//
// The default is deliberate. PKCS#1 v2.2 (RFC 8017 appendix A.2.1) makes SHA-1
// OAEP's default digest, so an unnamed hash could honestly mean SHA-1 -- and
// answering SHA-256 instead is a silent substitution that fails as an
// indecipherable ciphertext rather than as a wrong parameter. It resolves to
// SHA-256 anyway because that is what this service's encrypt half has always
// produced for an unnamed digest, and matching it is what makes an
// encrypt/decrypt round trip work at all; a peer that genuinely means RFC 8017's
// default gets an honest refusal when it says so, because SHA-1 named
// explicitly -- in CK_RSA_PKCS_OAEP_PARAMS.hashAlg or on any other transport --
// is rejected outright rather than quietly upgraded to a digest it did not ask
// for and cannot reproduce.
func asymDecrypterOpts(req *transport.DecryptRequest) (crypto.DecrypterOpts, error) {
	switch strings.ToLower(req.Padding) {
	case "", "pkcs1v15":
		if !types.AllowLegacyKeyWrap() {
			return nil, legacyRSAPKCS1v15Refusal(
				"Decrypt's asymmetric fallback",
				`Set padding="oaep" instead`)
		}
		return nil, nil
	case "oaep":
		h, err := ResolveOAEPHash(req.Hash)
		if err != nil {
			return nil, err
		}
		if h == 0 {
			return nil, &ErrValidation{
				Sentinel: ErrInvalidHashFunction,
				Detail:   "RSA-OAEP requires a hash algorithm; hash \"NONE\" is not valid",
			}
		}
		return &rsa.OAEPOptions{Hash: h, Label: req.Label}, nil
	default:
		return nil, &ErrValidation{
			Sentinel: ErrInvalidSignatureScheme,
			Detail:   "unsupported decryption padding: " + req.Padding,
		}
	}
}

// EncryptAsym encrypts plaintext using an RSA public key with OAEP padding.
// The key must be an RSA key. The key's current version's public key
// encrypts, and KeyVersion reports it. Implements the CryptoServicer
// interface.
func (s *XKMSService) EncryptAsym(ctx context.Context, req *transport.EncryptAsymRequest) (resp *transport.EncryptAsymResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpEncrypt, metricsBackend, start, err) }()

	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil encrypt-asym request"}
	}

	k, err := s.resolveKeyIn(ctx, req.Backend, req.KeyID)
	if err != nil {
		return nil, err
	}
	if err := s.admitKey(ctx, k, keypolicy.OpEncrypt, uint64(len(req.Plaintext))); err != nil {
		return nil, err
	}
	cur, err := k.current()
	if err != nil {
		return nil, err
	}
	b, attrs := k.backend, cur.attrs

	// Get the key and extract the RSA public key
	privKey, err := b.GetKey(ctx, attrs)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "failed to get key", Err: err}
	}

	keySigner, ok := privKey.(crypto.Signer)
	if !ok {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "key does not implement crypto.Signer"}
	}

	rsaPub, ok := keySigner.Public().(*rsa.PublicKey)
	if !ok {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "key is not RSA, asymmetric encryption requires RSA"}
	}

	// Use the specified hash or default to SHA-256 for OAEP.
	// SHA-1 OAEP is rejected: no blobs have ever been persisted with SHA-1
	// OAEP in this codebase (the wrap path has always defaulted to SHA-256),
	// so there is no compatibility requirement to accept it on either side.
	//
	// ResolveOAEPHash checks the name, not the resolved hash, so the refusal
	// holds even in a deployment that set crypto.allow_weak_hashes: OAEP has no
	// legacy blobs to read, so the escape hatch that exists for signing does not
	// apply here. It is the same gate asymDecrypterOpts uses, which is what
	// keeps the two halves of an OAEP operation on one digest vocabulary.
	h, err := ResolveOAEPHash(req.Hash)
	if err != nil {
		return nil, err
	}
	if h == 0 {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidHashFunction,
			Detail:   "RSA-OAEP requires a hash algorithm; hash \"NONE\" is not valid",
		}
	}

	// The label is the caller's, not a hardcoded empty one. It is RFC 8017's
	// encoding parameter L, and asymDecrypterOpts already passes the matching
	// DecryptRequest.Label to rsa.OAEPOptions -- so encrypting under nil while
	// decrypting under the caller's value meant the two halves of one OAEP
	// operation used different labels and the round trip could never close.
	ciphertext, err := rsa.EncryptOAEP(h.New(), rand.Reader, rsaPub, req.Plaintext, req.Label)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrEncryptionFailed, Detail: "RSA OAEP encryption failed", Err: err}
	}

	return &transport.EncryptAsymResponse{
		Ciphertext: ciphertext,
		KeyVersion: cur.number,
	}, nil
}

// buildECDHKDFParams maps the wire-level KDF fields of a DeriveKeyECDH
// request onto types.KDFParams.
//
// The wire carries a salt and an info field, which are HKDF's vocabulary.
// SP 800-108 has neither: its fixed input data is built from a Label and a
// Context. The mapping is therefore explicit rather than positional:
//
//	HKDF, X9.63, SP 800-56A  KDFSalt -> Salt, KDFInfo -> Info; KDFLabel rejected
//	SP 800-108 counter       KDFInfo -> Context, KDFLabel -> Label; KDFSalt rejected
//	SP 800-108 feedback      KDFInfo -> Context, KDFLabel -> Label, KDFSalt -> IV (K(0))
//
// A salt supplied for SP 800-108 counter mode, or a label supplied for a
// construction that has no label, is rejected rather than dropped: there is no
// input for it to become, and silently discarding it would derive a key from
// parameters the caller did not choose.
//
// KDFLabel is the SP 800-108 Label, and it is what gives an ECDH derivation
// domain separation. Without it, two protocols deriving from the same shared
// secret with the same Context get the same key; SP 800-108r1 §4 binds the
// Label into the fixed input data precisely so they do not.
func buildECDHKDFParams(req *transport.DeriveKeyECDHRequest, keyLength int) (*types.KDFParams, error) {
	algorithm, err := parseKDFAlgorithm(req.KDFAlgorithm)
	if err != nil {
		return nil, err
	}

	params := &types.KDFParams{
		Algorithm: algorithm,
		Hash:      parseKDFHash(req.KDFHash),
		KeyLength: keyLength,
	}

	switch params.Algorithm {
	case types.KDFAlgorithmRaw:
		// CKD_NULL runs no derivation, so it consumes no hash and no shared
		// info: PKCS#11 v3.2's CK_ECDH1_DERIVE_PARAMS requires pSharedData to
		// be NULL with it. parseKDFHash defaults an unnamed hash to SHA-256,
		// which would name a digest for a step that does not exist, so the
		// field is cleared rather than defaulted. Anything the caller did
		// supply is refused, not dropped -- a caller that believes its shared
		// info separates its key from another party's must not be given the
		// other party's key.
		params.Hash = ""
		if req.KDFHash != "" {
			return nil, &ErrValidation{
				Sentinel: ErrInvalidKeyAttributes,
				Detail:   "kdf_hash is not an input to RAW; CKD_NULL applies no key derivation function",
			}
		}
		for _, supplied := range []struct {
			name  string
			value []byte
		}{
			{"kdf_salt", req.KDFSalt},
			{"kdf_info", req.KDFInfo},
			{"kdf_label", req.KDFLabel},
		} {
			if len(supplied.value) > 0 {
				return nil, &ErrValidation{
					Sentinel: ErrInvalidKeyAttributes,
					Detail:   supplied.name + " is not an input to RAW; CKD_NULL applies no key derivation function",
				}
			}
		}

	case types.KDFAlgorithmSP800108Counter:
		if len(req.KDFSalt) > 0 {
			return nil, &ErrValidation{
				Sentinel: ErrInvalidKeyAttributes,
				Detail:   "kdf_salt is not an input to SP800-108-COUNTER",
			}
		}
		params.Label = req.KDFLabel
		params.Context = req.KDFInfo

	case types.KDFAlgorithmSP800108Feedback:
		params.Label = req.KDFLabel
		params.Context = req.KDFInfo
		params.IV = req.KDFSalt

	default:
		if len(req.KDFLabel) > 0 {
			return nil, &ErrValidation{
				Sentinel: ErrInvalidKeyAttributes,
				Detail:   "kdf_label is not an input to " + string(params.Algorithm),
			}
		}
		params.Salt = req.KDFSalt
		params.Info = req.KDFInfo
	}

	return params, nil
}

// params maps the wire-level KDF fields of a DeriveKey request onto the
// canonical kdf.KDFParams for this construction, refusing any field the
// construction has no input for.
func (b deriveKeyBridge) params(req *transport.DeriveKeyRequest, keyLength int, h crypto.Hash) (*kdf.KDFParams, error) {
	notApplicable := func(field string) error {
		return &ErrValidation{
			Sentinel: ErrInvalidKeyAttributes,
			Detail:   field + " is not an input to " + req.Algorithm,
		}
	}

	params := &kdf.KDFParams{
		Algorithm: b.newAdapter().Algorithm(),
		KeyLength: keyLength,
		Hash:      h,
	}

	switch {
	case b.usesSaltInfo:
		params.Salt = req.Salt
		params.Info = req.Info
	case b.usesSaltAsIV:
		// Feedback Mode: the salt is K(0), and info still has no home.
		params.IV = req.Salt
		if len(req.Info) > 0 {
			return nil, notApplicable("info")
		}
	default:
		if len(req.Salt) > 0 {
			return nil, notApplicable("salt")
		}
		if len(req.Info) > 0 {
			return nil, notApplicable("info")
		}
	}

	if b.usesLabelContext {
		params.Label = req.Label
		params.Context = req.Context
		return params, nil
	}
	if len(req.Label) > 0 {
		return nil, notApplicable("label")
	}
	if len(req.Context) > 0 {
		return nil, notApplicable("context")
	}

	return params, nil
}

// DeriveKey derives a key using the specified KDF algorithm.
// Supports HKDF, SP800-108-COUNTER, SP800-108-FEEDBACK, and SP800-108-DOUBLE-PIPELINE.
// Implements the CryptoServicer interface.
//
// This is the only implementation of the operation. Every transport reaches it:
// the gRPC service used to run its own copy of the adapter dispatch and
// parameter assembly against pkg/crypto/kdf directly, which is both the layering
// violation the project forbids and a source of silent divergence, since two
// assemblies of the same primitive both produce plausible keys.
//
// The base key is named one of two ways, never both (deriveBaseKeyMaterial):
// as raw input_key_material the caller already holds, or as the identity
// (backend + key_id) of a key the backend holds. In the second form the KDF
// runs inside the backend, over the real key material, and only the derived
// bytes come back — see types.SymmetricKeyDeriver for why that has to happen
// there and not in the caller's address space.
//
// Requests that name a capability this operation does not implement — storing
// the result — are refused with ErrOperationNotSupported rather than being
// answered with an exported key the caller did not ask for. A backend that
// refuses the derivation itself because it is a genuine capability boundary
// (see isBackendCapabilityRefusal) is classified the same way, rather than as
// the generic key-derivation failure deriveBaseKeyMaterial otherwise reports.
func (s *XKMSService) DeriveKey(ctx context.Context, req *transport.DeriveKeyRequest) (resp *transport.DeriveKeyResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = s.metricsBackendName(req.Backend)
	}
	defer func() { recordServiceOp(metrics.OpDeriveKey, metricsBackend, start, err) }()

	if req == nil {
		return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: "nil derive-key request"}
	}

	algorithm := strings.ToLower(strings.TrimSpace(req.Algorithm))
	if algorithm == "" {
		algorithm = "hkdf"
	}

	bridge, ok := kdfFactory[algorithm]
	if !ok {
		return nil, &ErrValidation{Sentinel: ErrOperationNotSupported, Detail: "unsupported KDF algorithm: " + req.Algorithm}
	}

	h, err := ResolveHash(req.Hash)
	if err != nil {
		return nil, err
	}
	if h == 0 {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidHashFunction,
			Detail:   "key derivation requires a hash algorithm; hash \"NONE\" is not valid",
		}
	}

	keyLength := int(req.KeyLength)
	if keyLength <= 0 {
		keyLength = defaultDerivedKeyLength
	}
	// Refused before any KDF parameter assembly or backend work: a caller
	// that names an oversized key_length must not cause an adapter in
	// pkg/crypto/kdf to preallocate on its behalf. types.KDFParams.Derive and
	// types.DeriveFromKeyMaterial enforce the same ceiling as the actual
	// gate; this is the same check, reported as request validation instead of
	// an operation failure so it surfaces as InvalidArgument, matching every
	// other malformed KDF field this function reports (go-xkms#1259).
	if keyLength > types.MaxDerivedKeyLength {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidKeyAttributes,
			Detail:   fmt.Sprintf("key_length %d exceeds the maximum of %d bytes", keyLength, types.MaxDerivedKeyLength),
		}
	}

	params, err := bridge.params(req, keyLength, h)
	if err != nil {
		return nil, err
	}

	// Refused before the base key is resolved: a request the operation cannot
	// complete must not cause a backend to unseal or release anything.
	if req.StoreResult {
		return nil, &ErrOperationWrap{
			Sentinel: ErrOperationNotSupported,
			Detail:   "storing a derived key is not supported; set store_result to false",
		}
	}

	derivedKey, keyVersion, err := s.deriveBaseKeyMaterial(ctx, req, params)
	if err != nil {
		if isBackendCapabilityRefusal(err) {
			return nil, &ErrOperationWrap{
				Sentinel: ErrOperationNotSupported,
				Detail:   "key derivation is not supported by this backend",
				Err:      err,
			}
		}
		return nil, err
	}

	return &transport.DeriveKeyResponse{
		DerivedKey: derivedKey,
		Algorithm:  req.Algorithm,
		KeyLength:  len(derivedKey),
		KeyVersion: keyVersion,
	}, nil
}

// DeriveKeyECDH performs ECDH key agreement against a peer public key and runs
// the resulting shared secret through a KDF to produce a symmetric key.
//
// The named backend must expose a key provider implementing
// types.KeyAgreementProvider; backends that do not (software-only providers,
// most cloud KMS backends) yield ErrOperationNotSupported, which is a genuine
// capability boundary rather than a missing implementation.
//
// The agreement uses the local key's current version, or the enabled version
// KeyVersion names; the response reports which, since the peer must hold
// that version's public key for the two sides to agree.
// Implements the CryptoServicer interface.
func (s *XKMSService) DeriveKeyECDH(ctx context.Context, req *transport.DeriveKeyECDHRequest) (resp *transport.DeriveKeyECDHResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = req.Backend
	}
	defer func() { recordServiceOp(metrics.OpDeriveKeyECDH, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.KeyID == "" {
		return nil, requiredField("key_id")
	}
	if req.Backend == "" {
		return nil, requiredField("backend")
	}
	if len(req.PeerPublicKey) == 0 {
		return nil, requiredField("peer_public_key")
	}

	// Refused before any backend or key lookup: a caller that names an
	// oversized key_length must not cause the backend to be resolved, the
	// key attributes fetched, or (once it runs) ECDH computed, only to have
	// the result handed to a KDF adapter that preallocates on the caller's
	// behalf. types.KDFParams.Derive enforces the same ceiling as the actual
	// gate (every DeriveKeyECDH backend validates through it); this is the
	// same check, reported as request validation instead of the generic
	// ErrKeyAgreementFailed so it surfaces as InvalidArgument, matching every
	// other malformed request field this function reports (go-xkms#1259).
	if req.KeyLength > types.MaxDerivedKeyLength {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidKeyAttributes,
			Detail:   fmt.Sprintf("key_length %d exceeds the maximum of %d bytes", req.KeyLength, types.MaxDerivedKeyLength),
		}
	}

	b, err := s.resolveTenantBackend(req.Backend, scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, roleLookupError("backend", req.Backend, err)
	}

	agreement, ok := b.KeyProvider().(types.KeyAgreementProvider)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrOperationNotSupported,
			Backend:  req.Backend,
			Detail:   "does not support ECDH key agreement",
		}
	}

	k, err := s.resolveKey(ctx, b, req.Backend, req.KeyID)
	if err != nil {
		return nil, roleLookupError("key", req.KeyID, err)
	}
	// Every version of a key shares its algorithm, so the request is
	// validated against any one of them; the version used is resolved in
	// the audited decision below, so a version refusal is audited too.
	if attrs := k.representative(); attrs.KeyAlgorithm != x509.ECDSA {
		return nil, &ErrValidation{
			Sentinel: ErrInvalidKeyAlgorithm,
			Detail:   "key must be an ECDSA key for ECDH, got: " + attrs.KeyAlgorithm.String(),
		}
	}

	keyLength := req.KeyLength
	if keyLength <= 0 {
		keyLength = defaultECDHKeyLength
	}

	params, err := buildECDHKDFParams(req, keyLength)
	if err != nil {
		return nil, err
	}
	resp = &transport.DeriveKeyECDHResponse{}
	err = s.admitKeyRun(ctx, k, keypolicy.OpDeriveKey, keyUse{requested: req.KeyVersion}, func() (string, error) {
		version, err := k.use(req.KeyVersion)
		if err != nil {
			return "", roleLookupError("key", req.KeyID, err)
		}
		derivedKey, err := agreement.DeriveKeyECDH(ctx, version.attrs, req.PeerPublicKey, params)
		if err != nil {
			return keyVersionList(version.number), &ErrOperationWrap{Sentinel: ErrKeyAgreementFailed, Err: err}
		}
		resp.DerivedKey, resp.KeyVersion = derivedKey, version.number
		return keyVersionList(version.number), nil
	})
	if err != nil {
		return nil, err
	}
	return resp, nil
}

// AttestKey returns a cryptographic attestation proving a key resides in
// hardware and never left the secure boundary.
//
// The named backend must expose a key provider implementing
// types.AttestingKeyProvider (TPM 2.0, PKCS#11). Software and cloud providers
// that cannot attest yield ErrOperationNotSupported — a real capability
// boundary, not a stub.
//
// AttestKey is not admitted through the key's policy: an attestation proves
// where the key resides and releases no key material, and a revoked or
// disabled key's provenance still has to be provable to audit it.
// Implements the CryptoServicer interface.
func (s *XKMSService) AttestKey(ctx context.Context, req *transport.AttestKeyRequest) (resp *transport.AttestKeyResponse, err error) {
	start := time.Now()
	metricsBackend := ""
	if req != nil {
		metricsBackend = req.Backend
	}
	defer func() { recordServiceOp(metrics.OpAttestKey, metricsBackend, start, err) }()

	if req == nil {
		return nil, ErrNilRequest
	}
	if req.Backend == "" {
		return nil, requiredField("backend")
	}
	if req.KeyID == "" {
		return nil, requiredField("key_id")
	}

	b, err := s.resolveTenantBackend(req.Backend, scopedTenantIDFromContext(ctx))
	if err != nil {
		return nil, roleLookupError("backend", req.Backend, err)
	}

	attester, ok := b.KeyProvider().(types.AttestingKeyProvider)
	if !ok {
		return nil, &ErrBackendUnsupported{
			Sentinel: ErrOperationNotSupported,
			Backend:  req.Backend,
			Detail:   "does not support attestation",
		}
	}

	// The key's current version is attested.
	k, err := s.resolveKey(ctx, b, req.Backend, req.KeyID)
	if errors.Is(err, ErrKeyNotFound) {
		return nil, &ErrRoleLookup{Role: "key", Name: req.KeyID, Err: ErrKeyNotFound}
	}
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "list keys", Err: err}
	}
	cur, err := k.current()
	if err != nil {
		return nil, &ErrRoleLookup{Role: "key", Name: req.KeyID, Err: err}
	}

	result, err := attester.AttestKey(ctx, cur.attrs, req.Nonce)
	if err != nil {
		return nil, &ErrOperationWrap{Sentinel: ErrAttestationFailed, Err: err}
	}

	stmt, ok := result.(*attestation.AttestationStatement)
	if !ok {
		return nil, &ErrOperationWrap{
			Sentinel: ErrAttestationFailed,
			Detail:   fmt.Sprintf("unexpected attestation result type %T", result),
		}
	}

	certChain := make([][]byte, 0, len(stmt.CertificateChain))
	for _, cert := range stmt.CertificateChain {
		certChain = append(certChain, cert.Raw)
	}

	return &transport.AttestKeyResponse{
		Format:             stmt.Format,
		CertificateChain:   certChain,
		AttestationData:    stmt.AttestationData,
		Signature:          stmt.Signature,
		SignatureAlgorithm: stmt.SignatureAlgorithm.String(),
		Nonce:              stmt.Nonce,
		Backend:            stmt.Backend,
	}, nil
}
