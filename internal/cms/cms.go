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

// Package cms reads a DER CMS SignedData message (RFC 5652, the successor of
// PKCS #7) and checks its one signature.
//
// It does not decide whether the signer is trusted: the caller checks the
// certificate [SignedData.Verify] returns against its own roots.
package cms

import (
	"bytes"
	"crypto"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"strconv"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The reasons a message is refused. Every error this package returns is an
// [errs.Joined] whose Lead, or an [errs.Detail] whose Err, is one of them.
var (
	// ErrMalformed indicates a message that does not decode as RFC 5652.
	ErrMalformed = errors.New("cms: malformed message")

	// ErrUnsupportedAlgorithm indicates a digest or signature algorithm
	// outside the supported set.
	ErrUnsupportedAlgorithm = errors.New("cms: unsupported algorithm")

	// ErrSignatureInvalid indicates a signature, or a digest under it, that
	// does not verify.
	ErrSignatureInvalid = errors.New("cms: signature does not verify")
)

// asn1SetTag is the DER identifier of a constructed SET, which replaces
// the [0] IMPLICIT tag of signed attributes before they are verified.
const asn1SetTag = 0x31

// The object identifiers of the algorithms, content types and attributes the
// package reads.
var (
	OIDSHA256 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 1}
	OIDSHA384 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 2}
	OIDSHA512 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 2, 3}

	OIDData             = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 1}
	OIDSignedData       = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 7, 2}
	OIDAttContentType   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 3}
	OIDAttMessageDigest = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 4}

	OIDRSAEncryption   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 1}
	OIDSHA256WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 11}
	OIDSHA384WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 12}
	OIDSHA512WithRSA   = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 1, 13}
	OIDECDSAWithSHA256 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 2}
	OIDECDSAWithSHA384 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 3}
	OIDECDSAWithSHA512 = asn1.ObjectIdentifier{1, 2, 840, 10045, 4, 3, 4}
)

// Digest is a digest algorithm a message may use.
type Digest struct {
	Hash crypto.Hash
	Sum  func(data []byte) []byte
}

var (
	digestSHA256 = Digest{Hash: crypto.SHA256, Sum: func(data []byte) []byte {
		sum := sha256.Sum256(data)
		return sum[:]
	}}
	digestSHA384 = Digest{Hash: crypto.SHA384, Sum: func(data []byte) []byte {
		sum := sha512.Sum384(data)
		return sum[:]
	}}
	digestSHA512 = Digest{Hash: crypto.SHA512, Sum: func(data []byte) []byte {
		sum := sha512.Sum512(data)
		return sum[:]
	}}
)

// digests maps a digest algorithm OID to its definition.
var digests = map[string]Digest{
	OIDSHA256.String(): digestSHA256,
	OIDSHA384.String(): digestSHA384,
	OIDSHA512.String(): digestSHA512,
}

// rsaSignatureDigests maps an RSA signature algorithm OID to its digest.
var rsaSignatureDigests = map[string]Digest{
	OIDSHA256WithRSA.String(): digestSHA256,
	OIDSHA384WithRSA.String(): digestSHA384,
	OIDSHA512WithRSA.String(): digestSHA512,
}

// signatureAlgorithms maps a signature algorithm OID to the public key
// algorithm the signer's certificate must have.
var signatureAlgorithms = map[string]x509.PublicKeyAlgorithm{
	OIDRSAEncryption.String():   x509.RSA,
	OIDSHA256WithRSA.String():   x509.RSA,
	OIDSHA384WithRSA.String():   x509.RSA,
	OIDSHA512WithRSA.String():   x509.RSA,
	OIDECDSAWithSHA256.String(): x509.ECDSA,
	OIDECDSAWithSHA384.String(): x509.ECDSA,
	OIDECDSAWithSHA512.String(): x509.ECDSA,
}

// ContentInfo is RFC 5652's ContentInfo.
type ContentInfo struct {
	ContentType asn1.ObjectIdentifier
	Content     asn1.RawValue `asn1:"explicit,tag:0"`
}

// SignedData is RFC 5652's SignedData.
type SignedData struct {
	Version          int
	DigestAlgorithms []pkix.AlgorithmIdentifier `asn1:"set"`
	EncapContentInfo EncapsulatedContentInfo
	Certificates     asn1.RawValue `asn1:"optional,tag:0"`
	CRLs             asn1.RawValue `asn1:"optional,tag:1"`
	SignerInfos      []SignerInfo  `asn1:"set"`
}

// EncapsulatedContentInfo is RFC 5652's EncapsulatedContentInfo: the content
// that is signed, and its type.
type EncapsulatedContentInfo struct {
	EContentType asn1.ObjectIdentifier
	EContent     []byte `asn1:"explicit,optional,tag:0"`
}

// SignerInfo is RFC 5652's SignerInfo. SID is an IssuerAndSerialNumber or
// a [0] subjectKeyIdentifier.
type SignerInfo struct {
	Version            int
	SID                asn1.RawValue
	DigestAlgorithm    pkix.AlgorithmIdentifier
	SignedAttrs        asn1.RawValue `asn1:"optional,tag:0"`
	SignatureAlgorithm pkix.AlgorithmIdentifier
	Signature          []byte
	UnsignedAttrs      asn1.RawValue `asn1:"optional,tag:1"`
}

// IssuerAndSerialNumber is RFC 5652's IssuerAndSerialNumber.
type IssuerAndSerialNumber struct {
	Issuer       asn1.RawValue
	SerialNumber *big.Int
}

// Attribute is RFC 5652's Attribute.
type Attribute struct {
	Type   asn1.ObjectIdentifier
	Values []asn1.RawValue `asn1:"set"`
}

// VerifyOptions widen what [SignedData.Verify] accepts.
type VerifyOptions struct {
	// RSASignatureAsDigest accepts a signer whose digest algorithm is given
	// as an RSA signature algorithm, and uses that algorithm's digest. RFC
	// 5652 asks for the digest's own identifier, but some signers do this.
	RSASignatureAsDigest bool
}

// DigestByOID returns the digest algorithm oid names, and false for one that
// is not supported.
func DigestByOID(oid asn1.ObjectIdentifier) (Digest, bool) {
	digest, ok := digests[oid.String()]
	return digest, ok
}

// Parse decodes message, a DER ContentInfo that holds a SignedData. It checks
// no signature: the content is not to be trusted before Verify.
func Parse(message []byte) (*SignedData, error) {
	var content ContentInfo
	if err := Unmarshal(message, &content, "ContentInfo"); err != nil {
		return nil, err
	}
	if !content.ContentType.Equal(OIDSignedData) {
		return nil, &errs.Detail{Err: ErrMalformed, Detail: "content type " + content.ContentType.String()}
	}
	signed := &SignedData{}
	if err := Unmarshal(content.Content.Bytes, signed, "SignedData"); err != nil {
		return nil, err
	}
	return signed, nil
}

// Verify verifies the message's one signer and returns the signer certificate
// and every certificate the message carries. It checks no chain.
//
// The signature is over the signed attributes, which must bind the content's
// type and digest. Only a message of type id-data may have none (RFC 5652
// section 5.3), and its signature is over the content itself. Nothing in such
// a message tells the two cases apart, so a caller that accepts id-data has to
// refuse content that is not in the form it expects.
func (s *SignedData) Verify(opts VerifyOptions) (*x509.Certificate, []*x509.Certificate, error) {
	certificates, err := x509.ParseCertificates(s.Certificates.Bytes)
	if err != nil {
		return nil, nil, &errs.Joined{Lead: ErrMalformed, Detail: "certificates", Cause: err}
	}
	if len(s.SignerInfos) != 1 {
		return nil, nil, &errs.Detail{Err: ErrMalformed, Detail: strconv.Itoa(len(s.SignerInfos)) + " signers"}
	}
	signer := s.SignerInfos[0]
	certificate, err := signerCertificate(signer.SID, certificates)
	if err != nil {
		return nil, nil, err
	}

	digest, ok := DigestByOID(signer.DigestAlgorithm.Algorithm)
	if !ok && opts.RSASignatureAsDigest {
		digest, ok = rsaSignatureDigests[signer.DigestAlgorithm.Algorithm.String()]
	}
	if !ok {
		return nil, nil, &errs.Detail{Err: ErrUnsupportedAlgorithm, Detail: "digest " + signer.DigestAlgorithm.Algorithm.String()}
	}
	keyAlgorithm, ok := signatureAlgorithms[signer.SignatureAlgorithm.Algorithm.String()]
	if !ok || keyAlgorithm != certificate.PublicKeyAlgorithm {
		return nil, nil, &errs.Detail{Err: ErrUnsupportedAlgorithm, Detail: "signature " + signer.SignatureAlgorithm.Algorithm.String()}
	}

	signed, err := s.signedBytes(signer, digest)
	if err != nil {
		return nil, nil, err
	}
	verifier := types.NewVerifier(&types.VerifyOpts{Hash: digest.Hash})
	if err := verifier.Verify(certificate.PublicKey, digest.Sum(signed), signer.Signature); err != nil {
		return nil, nil, &errs.Joined{Lead: ErrSignatureInvalid, Cause: err}
	}
	return certificate, certificates, nil
}

// signedBytes returns the bytes signer's signature is over: its signed
// attributes, once they are found to bind the content, or the content of an
// id-data message whose signer has none.
func (s *SignedData) signedBytes(signer SignerInfo, digest Digest) ([]byte, error) {
	content := s.EncapContentInfo
	if len(signer.SignedAttrs.FullBytes) == 0 {
		if !content.EContentType.Equal(OIDData) {
			return nil, &errs.Detail{Err: ErrMalformed, Detail: "no signed attributes"}
		}
		return content.EContent, nil
	}
	signed := slices.Clone(signer.SignedAttrs.FullBytes)
	signed[0] = asn1SetTag
	if err := checkSignedAttributes(signed, content.EContentType, digest.Sum(content.EContent)); err != nil {
		return nil, err
	}
	return signed, nil
}

// checkSignedAttributes checks that the DER SET of signed attributes names
// wantType as the content type and contentDigest as the message digest.
func checkSignedAttributes(signed []byte, wantType asn1.ObjectIdentifier, contentDigest []byte) error {
	var attributes []Attribute
	if _, err := asn1.UnmarshalWithParams(signed, &attributes, "set"); err != nil {
		return &errs.Joined{Lead: ErrMalformed, Detail: "signed attributes", Cause: err}
	}

	value, err := attributeValue(attributes, OIDAttContentType)
	if err != nil {
		return err
	}
	var contentType asn1.ObjectIdentifier
	if err := Unmarshal(value.FullBytes, &contentType, "content type attribute"); err != nil {
		return err
	}
	if !contentType.Equal(wantType) {
		return &errs.Detail{Err: ErrMalformed, Detail: "content type attribute " + contentType.String()}
	}

	value, err = attributeValue(attributes, OIDAttMessageDigest)
	if err != nil {
		return err
	}
	var messageDigest []byte
	if err := Unmarshal(value.FullBytes, &messageDigest, "message digest attribute"); err != nil {
		return err
	}
	if !bytes.Equal(messageDigest, contentDigest) {
		return &errs.Detail{Err: ErrSignatureInvalid, Detail: "message digest attribute"}
	}
	return nil
}

// attributeValue returns the single value of the attribute oid names.
func attributeValue(attributes []Attribute, oid asn1.ObjectIdentifier) (asn1.RawValue, error) {
	for _, attr := range attributes {
		if !attr.Type.Equal(oid) {
			continue
		}
		if len(attr.Values) != 1 {
			return asn1.RawValue{}, &errs.Detail{Err: ErrMalformed, Detail: "attribute " + oid.String() + " has " + strconv.Itoa(len(attr.Values)) + " values"}
		}
		return attr.Values[0], nil
	}
	return asn1.RawValue{}, &errs.Detail{Err: ErrMalformed, Detail: "no attribute " + oid.String()}
}

// signerCertificate returns the certificate sid identifies, by issuer and
// serial number or by [0] subject key identifier.
func signerCertificate(sid asn1.RawValue, certificates []*x509.Certificate) (*x509.Certificate, error) {
	if sid.Class == asn1.ClassContextSpecific && sid.Tag == 0 {
		for _, certificate := range certificates {
			if len(sid.Bytes) > 0 && bytes.Equal(certificate.SubjectKeyId, sid.Bytes) {
				return certificate, nil
			}
		}
		return nil, &errs.Detail{Err: ErrMalformed, Detail: "no certificate for the signer key identifier"}
	}

	var issuer IssuerAndSerialNumber
	if err := Unmarshal(sid.FullBytes, &issuer, "signer identifier"); err != nil {
		return nil, err
	}
	for _, certificate := range certificates {
		if bytes.Equal(certificate.RawIssuer, issuer.Issuer.FullBytes) && certificate.SerialNumber.Cmp(issuer.SerialNumber) == 0 {
			return certificate, nil
		}
	}
	return nil, &errs.Detail{Err: ErrMalformed, Detail: "no certificate for the signer issuer and serial number"}
}

// Unmarshal decodes data, named what in errors, into value and refuses
// trailing bytes.
func Unmarshal(data []byte, value any, what string) error {
	rest, err := asn1.Unmarshal(data, value)
	if err != nil {
		return &errs.Joined{Lead: ErrMalformed, Detail: what, Cause: err}
	}
	if len(rest) != 0 {
		return &errs.Detail{Err: ErrMalformed, Detail: what + " has trailing data"}
	}
	return nil
}
