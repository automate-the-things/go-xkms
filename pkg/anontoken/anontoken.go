// Package anontoken issues and redeems unlinkable tokens: the Privacy Pass
// publicly verifiable token, token type 0x0002 (blind RSA, 2048-bit
// modulus, RSABSSA-SHA384-PSS-Deterministic), pinned to RFC 9578 section 6
// with the token and challenge structures of RFC 9577.
//
// An Issuer signs a blinded TokenRequest without seeing the token it
// authorizes; a Client unblinds the response into a Token; a Verifier checks
// the token against the issuer's public key and the challenge, then spends
// its nonce, so a token redeems once. Blind RSA signatures are perfectly
// blind: nothing the issuer sees links a token to the issuance that
// produced it.
//
// The issuer and client run the blind RSA protocol of cloudflare/circl,
// which is not part of the Go Cryptographic Module; under FIPS 140 mode
// (crypto/fips140.Enabled) they are refused with ErrFIPSMode. The verifier
// is RSASSA-PSS verification from the standard library and runs in either
// mode.
package anontoken

import (
	"crypto/fips140"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// TokenTypeBlindRSA is the Privacy Pass token type 0x0002 (RFC 9578
	// section 6), the only type this package issues and redeems.
	TokenTypeBlindRSA uint16 = 0x0002

	// ModulusBits is the RSA modulus size token type 0x0002 requires.
	ModulusBits = 2048
	// Nk is the size in bytes of a blinded message, a blind signature and
	// an authenticator.
	Nk = ModulusBits / 8
	// NonceSize is the size of the client's token nonce.
	NonceSize = 32
	// SaltSize is the RSASSA-PSS salt length (SHA-384 digest size).
	SaltSize = 48

	// TokenRequestSize is token_type(2) || truncated_token_key_id(1) ||
	// blinded_msg(Nk).
	TokenRequestSize = 2 + 1 + Nk
	// TokenResponseSize is blind_sig(Nk).
	TokenResponseSize = Nk
	// TokenSize is token_type(2) || nonce(32) || challenge_digest(32) ||
	// token_key_id(32) || authenticator(Nk).
	TokenSize = 2 + NonceSize + sha256.Size + sha256.Size + Nk

	// tokenInputSize is the signed prefix of a token: everything but the
	// authenticator.
	tokenInputSize = TokenSize - Nk
)

var (
	// ErrMalformed reports an encoding that does not parse: wrong length,
	// an out-of-range field, or a value outside the RSA group.
	ErrMalformed = errors.New("anontoken: malformed encoding")
	// ErrTokenType reports a token type other than TokenTypeBlindRSA.
	ErrTokenType = errors.New("anontoken: unsupported token type")
	// ErrKeyID reports a token or request naming another issuer key.
	ErrKeyID = errors.New("anontoken: token key ID does not match the issuer key")
	// ErrChallenge reports a token minted for another challenge.
	ErrChallenge = errors.New("anontoken: token challenge digest does not match the challenge")
	// ErrInvalidToken reports a token whose authenticator does not verify.
	ErrInvalidToken = errors.New("anontoken: token authenticator does not verify")
	// ErrTokenSpent reports a token whose nonce was already redeemed.
	ErrTokenSpent = errors.New("anontoken: token already spent")
	// ErrKeySize reports an RSA key whose modulus is not ModulusBits.
	ErrKeySize = fmt.Errorf("anontoken: token type 0x0002 needs a %d-bit RSA modulus", ModulusBits)
	// ErrFIPSMode reports issuance or token requests under FIPS 140 mode:
	// blind RSA comes from cloudflare/circl, outside the Go Cryptographic
	// Module.
	ErrFIPSMode = errors.New("anontoken: blind RSA uses cloudflare/circl, which is not part of the Go Cryptographic Module, and is refused under FIPS 140 mode")
)

// Challenge is the RFC 9577 TokenChallenge a token is minted for.
type Challenge struct {
	TokenType uint16
	// IssuerName names the issuer; 1 to 65535 bytes.
	IssuerName string
	// RedemptionContext is empty or exactly 32 bytes.
	RedemptionContext []byte
	// OriginInfo names the origins that accept the token; up to 65535
	// bytes, empty for a cross-origin token.
	OriginInfo string
}

// Marshal encodes the challenge: token_type || issuer_name<1..2^16-1> ||
// redemption_context<0..32> || origin_info<0..2^16-1>.
func (c Challenge) Marshal() ([]byte, error) {
	if len(c.IssuerName) == 0 || len(c.IssuerName) > 0xffff {
		return nil, fmt.Errorf("%w: issuer name is %d bytes", ErrMalformed, len(c.IssuerName))
	}
	if n := len(c.RedemptionContext); n != 0 && n != 32 {
		return nil, fmt.Errorf("%w: redemption context is %d bytes, want 0 or 32", ErrMalformed, n)
	}
	if len(c.OriginInfo) > 0xffff {
		return nil, fmt.Errorf("%w: origin info is %d bytes", ErrMalformed, len(c.OriginInfo))
	}
	b := make([]byte, 0, 2+2+len(c.IssuerName)+1+len(c.RedemptionContext)+2+len(c.OriginInfo))
	b = binary.BigEndian.AppendUint16(b, c.TokenType)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.IssuerName)))
	b = append(b, c.IssuerName...)
	b = append(b, byte(len(c.RedemptionContext)))
	b = append(b, c.RedemptionContext...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(c.OriginInfo)))
	b = append(b, c.OriginInfo...)
	return b, nil
}

// Digest is the token's challenge_digest: SHA-256 of the encoded challenge.
func (c Challenge) Digest() ([sha256.Size]byte, error) {
	b, err := c.Marshal()
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// Token is an RFC 9577 token of type 0x0002.
type Token struct {
	TokenType       uint16
	Nonce           [NonceSize]byte
	ChallengeDigest [sha256.Size]byte
	TokenKeyID      [sha256.Size]byte
	Authenticator   []byte
}

// ParseToken decodes a TokenSize-byte token.
func ParseToken(b []byte) (*Token, error) {
	if len(b) != TokenSize {
		return nil, fmt.Errorf("%w: token is %d bytes, want %d", ErrMalformed, len(b), TokenSize)
	}
	t := &Token{TokenType: binary.BigEndian.Uint16(b)}
	off := 2
	off += copy(t.Nonce[:], b[off:])
	off += copy(t.ChallengeDigest[:], b[off:])
	off += copy(t.TokenKeyID[:], b[off:])
	t.Authenticator = append([]byte(nil), b[off:]...)
	return t, nil
}

// Marshal encodes the token.
func (t *Token) Marshal() []byte {
	return append(t.input(), t.Authenticator...)
}

// input is the token_input the authenticator signs: the token without its
// authenticator.
func (t *Token) input() []byte {
	b := make([]byte, 0, tokenInputSize)
	b = binary.BigEndian.AppendUint16(b, t.TokenType)
	b = append(b, t.Nonce[:]...)
	b = append(b, t.ChallengeDigest[:]...)
	b = append(b, t.TokenKeyID[:]...)
	return b
}

var (
	oidRSASSAPSS = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 10}
	oidMGF1      = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 8}
	oidSHA384    = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
)

type hashAlgorithm struct {
	Algorithm asn1.ObjectIdentifier
}

type maskGenAlgorithm struct {
	Algorithm asn1.ObjectIdentifier
	Hash      hashAlgorithm
}

type pssParameters struct {
	Hash       hashAlgorithm    `asn1:"explicit,tag:0"`
	MGF        maskGenAlgorithm `asn1:"explicit,tag:1"`
	SaltLength int              `asn1:"explicit,tag:2"`
}

type pssAlgorithm struct {
	Algorithm  asn1.ObjectIdentifier
	Parameters pssParameters
}

type subjectPublicKeyInfo struct {
	Algorithm pssAlgorithm
	PublicKey asn1.BitString
}

// MarshalPublicKey encodes the issuer key as RFC 9578 section 6.5 names
// it: a SubjectPublicKeyInfo with algorithm id-RSASSA-PSS and parameters
// SHA-384, MGF1 with SHA-384, salt length 48.
func MarshalPublicKey(pk *rsa.PublicKey) ([]byte, error) {
	if err := checkKeySize(pk); err != nil {
		return nil, err
	}
	rsaKey := x509.MarshalPKCS1PublicKey(pk)
	return asn1.Marshal(subjectPublicKeyInfo{
		Algorithm: pssAlgorithm{
			Algorithm: oidRSASSAPSS,
			Parameters: pssParameters{
				Hash:       hashAlgorithm{Algorithm: oidSHA384},
				MGF:        maskGenAlgorithm{Algorithm: oidMGF1, Hash: hashAlgorithm{Algorithm: oidSHA384}},
				SaltLength: SaltSize,
			},
		},
		PublicKey: asn1.BitString{Bytes: rsaKey, BitLength: 8 * len(rsaKey)},
	})
}

// TokenKeyID is the token_key_id: SHA-256 of MarshalPublicKey.
func TokenKeyID(pk *rsa.PublicKey) ([sha256.Size]byte, error) {
	enc, err := MarshalPublicKey(pk)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(enc), nil
}

func checkKeySize(pk *rsa.PublicKey) error {
	if pk == nil || pk.N == nil || pk.N.BitLen() != ModulusBits {
		return ErrKeySize
	}
	return nil
}

func refuseFIPS() error {
	if fips140.Enabled() {
		return ErrFIPSMode
	}
	return nil
}
