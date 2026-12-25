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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"math/big"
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
	algorithm     string
	hash          crypto.Hash
	keyAttributes *types.KeyAttributes
	isPSS         bool
}

// NewSigningMethodSigner creates a new SigningMethod for crypto.Signer keys.
// The signing algorithm is determined from the key attributes, and the hash
// from the algorithm (RFC 7518 Section 3.1): attributes that leave Hash unset
// get the algorithm's hash, and attributes that name a different one are
// refused with ErrInvalidSignatureAlgorithm. EdDSA takes no hash.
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
		algorithm:     algorithm,
		hash:          hash,
		keyAttributes: keyAttrs,
		isPSS:         isPSS,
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
	if sm.keyAttributes.KeyAlgorithm == x509.Ed25519 {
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

// Sign signs the signing string using the provided crypto.Signer key.
// The key must implement crypto.Signer interface.
func (sm *SigningMethodSigner) Sign(signingString string, key interface{}) ([]byte, error) {
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, ErrInvalidKey
	}

	// Ed25519 signs raw message (unhashed)
	if sm.keyAttributes.KeyAlgorithm == x509.Ed25519 {
		return signer.Sign(rand.Reader, []byte(signingString), crypto.Hash(0))
	}

	// For other algorithms, hash first
	hash := sm.hash.New()
	_, err := hash.Write([]byte(signingString))
	if err != nil {
		return nil, err
	}
	digest := hash.Sum(nil)

	var opts crypto.SignerOpts
	if sm.isPSS {
		opts = &rsa.PSSOptions{
			Hash:       sm.hash,
			SaltLength: rsa.PSSSaltLengthEqualsHash,
		}
	} else {
		opts = sm.hash
	}

	sig, err := signer.Sign(rand.Reader, digest, opts)
	if err != nil {
		return nil, err
	}

	// RFC 7518 §3.4: ES* JWS signatures are the raw fixed-width r||s
	// concatenation, not ASN.1 DER. crypto.Signer implementations return DER
	// (software ecdsa, TPM, PKCS#11) or occasionally raw already (some cloud
	// KMS backends); normalize to raw so every standards-compliant verifier
	// — including golang-jwt's ES methods — accepts the token.
	if sm.keyAttributes.KeyAlgorithm == x509.ECDSA {
		return ECDSASignatureForDigest(sig, signer.Public(), digest)
	}
	return sig, nil
}

// Verify verifies the signature of the signing string using the provided public key.
func (sm *SigningMethodSigner) Verify(signingString string, signature []byte, key interface{}) error {
	publicKey, ok := key.(crypto.PublicKey)
	if !ok {
		return ErrInvalidKey
	}

	// Ed25519 verifies raw message (unhashed)
	if sm.keyAttributes.KeyAlgorithm == x509.Ed25519 {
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

// SignWithSigner creates and signs a JWT using a crypto.Signer.
// This is a convenience function that handles the full signing process.
func (s *Signer) SignWithSigner(signer crypto.Signer, claims jwt.Claims, keyAttrs *types.KeyAttributes) (string, error) {
	method, err := NewSigningMethodSigner(keyAttrs)
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	return token.SignedString(signer)
}

// SignWithSignerAndKID creates and signs a JWT with a Key ID using a crypto.Signer.
func (s *Signer) SignWithSignerAndKID(signer crypto.Signer, claims jwt.Claims, keyAttrs *types.KeyAttributes, kid string) (string, error) {
	method, err := NewSigningMethodSigner(keyAttrs)
	if err != nil {
		return "", err
	}
	token := jwt.NewWithClaims(method, claims)
	token.Header["kid"] = kid
	return token.SignedString(signer)
}
