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

package jwt

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var (
	ErrInvalidSignatureAlgorithm = errors.New("jwt: invalid signature algorithm")
	ErrInvalidKey                = errors.New("jwt: invalid key type")

	// ErrMalformedECDSASignature is an ECDSA signature whose DER form has
	// trailing data or whose r or s is not in [1, N-1] for the key's curve.
	ErrMalformedECDSASignature = errors.New("jwt: malformed ECDSA signature")

	// ErrAmbiguousECDSASignature is an ECDSA signature that is both valid
	// DER and exactly two curve-widths long, so without the digest it
	// cannot be told whether it is DER or raw r||s.
	ErrAmbiguousECDSASignature = errors.New("jwt: ECDSA signature is both DER and raw r||s")

	// ErrECDSASignatureUnverified is an ECDSA signature that, read as DER
	// or as raw r||s, does not verify against the digest and public key.
	ErrECDSASignatureUnverified = errors.New("jwt: ECDSA signature does not verify")
)

// SigningMethodSigner implements jwt.SigningMethod for crypto.Signer keys.
// This enables JWT signing with hardware-backed keys (TPM, PKCS11, PKCS8)
// that implement the crypto.Signer interface.
type SigningMethodSigner struct {
	algorithm string
	hash      crypto.Hash // zero for EdDSA alone
	isPSS     bool
}

// NewSigningMethodSigner creates a new SigningMethod for crypto.Signer keys.
// The signing algorithm is determined from the key attributes, and the hash
// from the algorithm (RFC 7518 Section 3.1): attributes that leave Hash unset
// get the algorithm's hash, and attributes that name a different one are
// refused with ErrInvalidSignatureAlgorithm. EdDSA takes no hash. The
// algorithm alone decides the signature form; KeyAlgorithm is not read.
func NewSigningMethodSigner(keyAttrs *types.KeyAttributes) (*SigningMethodSigner, error) {
	isPSS := false
	algorithm, err := AlgorithmFromKeyAttributes(keyAttrs)
	if err != nil {
		return nil, err
	}
	hash := hashForAlgorithm(algorithm)
	if keyAttrs.Hash != 0 && keyAttrs.Hash != hash {
		want := "no hash"
		if hash != 0 {
			want = hash.String()
		}
		return nil, fmt.Errorf("%w: %s uses %s, the key attributes name %s",
			ErrInvalidSignatureAlgorithm, algorithm, want, keyAttrs.Hash)
	}
	if len(algorithm) > 0 && algorithm[0] == 'P' {
		isPSS = true
	}
	return &SigningMethodSigner{
		algorithm: algorithm,
		hash:      hash,
		isPSS:     isPSS,
	}, nil
}

// Alg returns the JWT algorithm string (RS256, ES256, EdDSA, etc.)
func (sm *SigningMethodSigner) Alg() string {
	return sm.algorithm
}

// Digest computes the hash digest of the signing string.
// For Ed25519, returns the raw message (Ed25519 signs unhashed).
func (sm *SigningMethodSigner) Digest(signingString string) ([]byte, error) {
	// Ed25519 signs raw message
	if sm.hash == 0 {
		return []byte(signingString), nil
	}
	hash := sm.hash.New()
	hash.Reset()
	_, err := hash.Write([]byte(signingString))
	if err != nil {
		return nil, err
	}
	return hash.Sum(nil), nil
}

// CheckKey reports whether the key of pub can make a signature of the method's
// algorithm, and returns ErrInvalidKey when it cannot. RS* and PS* take an RSA
// key of 2048 bits or more (RFC 7518 Sections 3.3 and 3.5), each ES* algorithm
// takes a key of its own curve (Section 3.4) and EdDSA takes an Ed25519 key. A
// key with a part missing, or an Ed25519 key of another length, is refused.
func (sm *SigningMethodSigner) CheckKey(pub crypto.PublicKey) error {
	fits := false
	switch key := pub.(type) {
	case *rsa.PublicKey:
		if strings.HasPrefix(sm.algorithm, "RS") || sm.isPSS {
			if key == nil || key.N == nil {
				return fmt.Errorf("%w: the RSA key has no modulus", ErrInvalidKey)
			}
			if bits := key.N.BitLen(); bits < types.RSAKeySize2048 {
				return fmt.Errorf("%w: %s needs an RSA key of %d bits or more, this one has %d",
					ErrInvalidKey, sm.algorithm, types.RSAKeySize2048, bits)
			}
			if key.E < 2 {
				return fmt.Errorf("%w: the RSA key has no public exponent", ErrInvalidKey)
			}
			fits = true
		}
	case *ecdsa.PublicKey:
		curve := curveForAlgorithm(sm.algorithm)
		fits = key != nil && curve != nil && key.Curve == curve
		if fits && !hasPoint(key) {
			return fmt.Errorf("%w: the ECDSA key has no point of its curve", ErrInvalidKey)
		}
	case ed25519.PublicKey:
		fits = sm.algorithm == string(EdDSA)
		if fits && len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: an Ed25519 key has %d bytes, this one has %d",
				ErrInvalidKey, ed25519.PublicKeySize, len(key))
		}
	}
	if !fits {
		return fmt.Errorf("%w: a signer with a %T cannot sign %s", ErrInvalidKey, pub, sm.algorithm)
	}
	return nil
}

// Sign signs the signing string using the provided crypto.Signer key.
// A nil key, or one that does not fit the algorithm (CheckKey), is refused with
// ErrInvalidKey and is not asked to sign. A crypto.MessageSigner is given the
// signing string itself, any other signer its digest.
func (sm *SigningMethodSigner) Sign(signingString string, key interface{}) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok || isNilSigner(signer) {
		return nil, ErrInvalidKey
	}
	public := signer.Public()
	if err := sm.CheckKey(public); err != nil {
		return nil, err
	}

	// EdDSA has no hash: its options are crypto.Hash(0), and the message is
	// signed unhashed.
	var opts crypto.SignerOpts = sm.hash
	if sm.isPSS {
		opts = &rsa.PSSOptions{
			Hash:       sm.hash,
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		}
	}

	if !strings.HasPrefix(sm.algorithm, "ES") {
		return crypto.SignMessage(signer, rand.Reader, []byte(signingString), opts)
	}

	// The digest also checks the signature below, so a signer that takes a
	// digest is given this one.
	digest, err := sm.Digest(signingString)
	if err != nil {
		return nil, err
	}
	var sig []byte
	if ms, ok := signer.(crypto.MessageSigner); ok {
		sig, err = ms.SignMessage(rand.Reader, []byte(signingString), opts)
	} else {
		sig, err = signer.Sign(rand.Reader, digest, opts)
	}
	if err != nil {
		return nil, err
	}

	// RFC 7518 §3.4: ES* JWS signatures are the raw fixed-width r||s
	// concatenation, not ASN.1 DER. crypto.Signer implementations return DER
	// (software ecdsa, TPM, PKCS#11) or occasionally raw already (some cloud
	// KMS backends); normalize to raw so every standards-compliant verifier
	// — including golang-jwt's ES methods — accepts the token.
	return ECDSASignatureForDigest(sig, public, digest)
}

// hasPoint reports whether key holds a point of its curve. PublicKey.Bytes
// checks the point, and panics when a coordinate is missing.
func hasPoint(key *ecdsa.PublicKey) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	_, err := key.Bytes()
	return err == nil
}

// isNilSigner reports whether signer holds no key: (*ecdsa.PrivateKey)(nil) is a
// crypto.Signer that is not nil itself, and its Public method panics.
func isNilSigner(signer crypto.Signer) bool {
	switch v := reflect.ValueOf(signer); v.Kind() {
	case reflect.Pointer, reflect.Slice, reflect.Map, reflect.Func, reflect.Chan:
		return v.IsNil()
	}
	return false
}

// Verify verifies the signature of the signing string using the provided public key.
func (sm *SigningMethodSigner) Verify(signingString string, signature []byte, key interface{}) error {
	publicKey, ok := key.(crypto.PublicKey)
	if !ok {
		return ErrInvalidKey
	}

	// Ed25519 verifies raw message (unhashed)
	if sm.hash == 0 {
		edKey, ok := publicKey.(ed25519.PublicKey)
		if !ok {
			return ErrInvalidKey
		}
		if !ed25519.Verify(edKey, []byte(signingString), signature) {
			return jwt.ErrSignatureInvalid
		}
		return nil
	}

	// For other algorithms, hash first
	h := sm.hash.New()
	h.Write([]byte(signingString))
	digest := h.Sum(nil)

	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		if sm.isPSS {
			opts := &rsa.PSSOptions{
				SaltLength: rsa.PSSSaltLengthEqualsHash,
				Hash:       sm.hash,
			}
			return rsa.VerifyPSS(pub, sm.hash, digest, signature, opts)
		}
		return rsa.VerifyPKCS1v15(pub, sm.hash, digest, signature)

	case *ecdsa.PublicKey:
		// Canonical form is the RFC 7518 raw r||s concatenation; DER is
		// accepted as a legacy fallback for tokens minted before the
		// normalization in Sign.
		if verifyECDSAP1363(pub, digest, signature) {
			return nil
		}
		if ecdsa.VerifyASN1(pub, digest, signature) {
			return nil
		}
		return jwt.ErrSignatureInvalid

	default:
		return &errs.Message{Msg: fmt.Sprintf("unsupported public key type: %T", publicKey)}
	}
}

// ECDSASignatureToP1363 converts an ECDSA signature to the RFC 7518 raw r||s
// form a JWS carries (RFC 7518 Section 3.4). DER input (the crypto.Signer
// norm) is parsed and re-encoded; input that is already exactly two
// curve-widths long is passed through untouched. Input that is both valid
// DER and two curve-widths long is refused with ErrAmbiguousECDSASignature:
// its encoding cannot be known without the digest, and
// ECDSASignatureForDigest resolves it.
func ECDSASignatureToP1363(sig []byte, pub crypto.PublicKey) ([]byte, error) {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, ErrInvalidKey
	}
	der, derErr := ecdsaDERToP1363(sig, ecPub)
	raw, rawErr := ecdsaRawToP1363(sig, ecPub)
	switch {
	case derErr == nil && rawErr == nil:
		return nil, ErrAmbiguousECDSASignature
	case derErr == nil:
		return der, nil
	case rawErr == nil:
		return raw, nil
	case len(sig) == 2*ecdsaByteLen(ecPub):
		return nil, rawErr
	default:
		return nil, derErr
	}
}

// ECDSASignatureForDigest converts an ECDSA signature over digest to the
// RFC 7518 raw r||s form, reading it as DER or as raw r||s, whichever
// verifies against digest under pub. A signature valid under neither
// reading is refused with ErrECDSASignatureUnverified, so the result is
// always a signature of digest by pub.
func ECDSASignatureForDigest(sig []byte, pub crypto.PublicKey, digest []byte) ([]byte, error) {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, ErrInvalidKey
	}
	var lastErr error
	for _, read := range []func([]byte, *ecdsa.PublicKey) ([]byte, error){ecdsaRawToP1363, ecdsaDERToP1363} {
		out, err := read(sig, ecPub)
		if err != nil {
			lastErr = err
			continue
		}
		if verifyECDSAP1363(ecPub, digest, out) {
			return out, nil
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %w", ErrECDSASignatureUnverified, lastErr)
	}
	return nil, ErrECDSASignatureUnverified
}

// ecdsaByteLen is the width of one scalar of the key's curve.
func ecdsaByteLen(pub *ecdsa.PublicKey) int {
	return (pub.Curve.Params().BitSize + 7) / 8
}

// ecdsaDERToP1363 reads sig as a DER ECDSA-Sig-Value with no trailing data.
func ecdsaDERToP1363(sig []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	var parsed struct{ R, S *big.Int }
	rest, err := asn1.Unmarshal(sig, &parsed)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "jwt: ECDSA signature is neither DER nor raw r||s", Err: err}
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d bytes after the DER sequence", ErrMalformedECDSASignature, len(rest))
	}
	// encoding/asn1 skips fields after the last one of the struct; the
	// sequence must hold r and s alone, encoded as DER re-encodes them.
	canonical, err := asn1.Marshal(parsed)
	if err != nil || !bytes.Equal(canonical, sig) {
		return nil, fmt.Errorf("%w: the DER sequence holds more than r and s", ErrMalformedECDSASignature)
	}
	return ecdsaScalarsToP1363(parsed.R, parsed.S, pub)
}

// ecdsaRawToP1363 reads sig as raw r||s (some cloud KMS signers): exactly
// two curve-widths long.
func ecdsaRawToP1363(sig []byte, pub *ecdsa.PublicKey) ([]byte, error) {
	byteLen := ecdsaByteLen(pub)
	if len(sig) != 2*byteLen {
		return nil, fmt.Errorf("%w: %d bytes, raw r||s is %d", ErrMalformedECDSASignature, len(sig), 2*byteLen)
	}
	return ecdsaScalarsToP1363(new(big.Int).SetBytes(sig[:byteLen]), new(big.Int).SetBytes(sig[byteLen:]), pub)
}

// ecdsaScalarsToP1363 encodes r and s as fixed-width r||s. A backend's reply
// is not trusted: FillBytes panics on a scalar wider than the curve, and a
// scalar outside [1, N-1] makes a signature every verifier rejects, so r
// and s must lie in that range first.
func ecdsaScalarsToP1363(r, s *big.Int, pub *ecdsa.PublicKey) ([]byte, error) {
	n := pub.Curve.Params().N
	for _, v := range []*big.Int{r, s} {
		if v == nil || v.Sign() <= 0 || v.Cmp(n) >= 0 {
			return nil, fmt.Errorf("%w: scalar outside [1, N-1] for %s", ErrMalformedECDSASignature, pub.Curve.Params().Name)
		}
	}
	byteLen := ecdsaByteLen(pub)
	out := make([]byte, 2*byteLen)
	r.FillBytes(out[:byteLen])
	s.FillBytes(out[byteLen:])
	return out, nil
}

// verifyECDSAP1363 verifies a raw r||s signature.
func verifyECDSAP1363(pub *ecdsa.PublicKey, digest, sig []byte) bool {
	byteLen := (pub.Curve.Params().BitSize + 7) / 8
	if len(sig) != 2*byteLen {
		return false
	}
	r := new(big.Int).SetBytes(sig[:byteLen])
	s := new(big.Int).SetBytes(sig[byteLen:])
	return ecdsa.Verify(pub, digest, r, s)
}

// AlgorithmFromKeyAttributes determines the JWT algorithm string from key attributes.
// Nil attributes are refused with ErrInvalidSignatureAlgorithm.
func AlgorithmFromKeyAttributes(keyAttrs *types.KeyAttributes) (string, error) {
	if keyAttrs == nil {
		return "", fmt.Errorf("%w: key attributes are nil", ErrInvalidSignatureAlgorithm)
	}
	switch keyAttrs.SignatureAlgorithm {
	case x509.PureEd25519:
		return "EdDSA", nil
	case x509.SHA256WithRSAPSS:
		return "PS256", nil
	case x509.SHA384WithRSAPSS:
		return "PS384", nil
	case x509.SHA512WithRSAPSS:
		return "PS512", nil
	case x509.ECDSAWithSHA256:
		return "ES256", nil
	case x509.ECDSAWithSHA384:
		return "ES384", nil
	case x509.ECDSAWithSHA512:
		return "ES512", nil
	case x509.SHA256WithRSA:
		return "RS256", nil
	case x509.SHA384WithRSA:
		return "RS384", nil
	case x509.SHA512WithRSA:
		return "RS512", nil
	default:
		return "", ErrInvalidSignatureAlgorithm
	}
}

// hashForAlgorithm returns the hash a JWS algorithm name fixes, or zero for
// EdDSA, which signs the message unhashed.
func hashForAlgorithm(algorithm string) crypto.Hash {
	switch {
	case strings.HasSuffix(algorithm, "256"):
		return crypto.SHA256
	case strings.HasSuffix(algorithm, "384"):
		return crypto.SHA384
	case strings.HasSuffix(algorithm, "512"):
		return crypto.SHA512
	default:
		return 0
	}
}

// curveForAlgorithm returns the curve an ES* algorithm name fixes, or nil for
// any other algorithm.
func curveForAlgorithm(algorithm string) elliptic.Curve {
	switch Algorithm(algorithm) {
	case ES256:
		return elliptic.P256()
	case ES384:
		return elliptic.P384()
	case ES512:
		return elliptic.P521()
	default:
		return nil
	}
}

// SignWithSigner creates and signs a JWT using a crypto.Signer.
// This is a convenience function that handles the full signing process.
// A signer whose key does not fit the algorithm keyAttrs name is refused with
// ErrInvalidKey and is not asked to sign (SigningMethodSigner.CheckKey).
func (s *Signer) SignWithSigner(signer crypto.Signer, claims jwt.Claims, keyAttrs *types.KeyAttributes) (string, error) {
	method, err := NewSigningMethodSigner(keyAttrs)
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	return token.SignedString(signer)
}

// SignWithSignerAndKID creates and signs a JWT with a Key ID using a crypto.Signer.
// It refuses the signers SignWithSigner refuses.
func (s *Signer) SignWithSignerAndKID(signer crypto.Signer, claims jwt.Claims, keyAttrs *types.KeyAttributes, kid string) (string, error) {
	method, err := NewSigningMethodSigner(keyAttrs)
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid
	return token.SignedString(signer)
}
