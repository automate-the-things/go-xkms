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

package cms

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
	"testing"
	"time"
)

var (
	oidTSTInfo = asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 16, 1, 4}
	oidSHA1    = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
)

func mustMarshal(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return der
}

// newSigner returns a key and a self-signed certificate for it.
func newSigner(t *testing.T, key crypto.Signer) (crypto.Signer, *x509.Certificate) {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "cms signer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		SubjectKeyId: []byte("cms signer key"),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return key, certificate
}

func newRSAKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

func newECDSAKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key
}

// message is a SignedData under construction.
type message struct {
	contentType asn1.ObjectIdentifier
	content     []byte
	digest      asn1.ObjectIdentifier
	signature   asn1.ObjectIdentifier
	// attributes are the signed attributes; none are written when it is nil.
	attributes []Attribute
}

// attributesOf are the signed attributes that bind content of contentType.
func attributesOf(t *testing.T, contentType asn1.ObjectIdentifier, content []byte) []Attribute {
	t.Helper()
	return []Attribute{
		{Type: OIDAttContentType, Values: []asn1.RawValue{{FullBytes: mustMarshal(t, contentType)}}},
		{Type: OIDAttMessageDigest, Values: []asn1.RawValue{{FullBytes: mustMarshal(t, digestSHA256.Sum(content))}}},
	}
}

// sign returns m signed with SHA-256 by key. The signature is over the signed
// attributes, or over the content when there are none.
func (m message) sign(t *testing.T, key crypto.Signer, certificate *x509.Certificate) *SignedData {
	t.Helper()
	signer := SignerInfo{
		Version: 1,
		SID: asn1.RawValue{FullBytes: mustMarshal(t, IssuerAndSerialNumber{
			Issuer: asn1.RawValue{FullBytes: certificate.RawIssuer}, SerialNumber: certificate.SerialNumber,
		})},
		DigestAlgorithm:    pkix.AlgorithmIdentifier{Algorithm: m.digest},
		SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: m.signature},
	}
	signed := m.content
	if m.attributes != nil {
		var attributes []byte
		for _, attribute := range m.attributes {
			attributes = append(attributes, mustMarshal(t, attribute)...)
		}
		signed = mustMarshal(t, asn1.RawValue{Tag: asn1.TagSet, IsCompound: true, Bytes: attributes})
		signer.SignedAttrs = asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: attributes}
	}
	signature, err := key.Sign(rand.Reader, digestSHA256.Sum(signed), crypto.SHA256)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	signer.Signature = signature
	return &SignedData{
		Version:          1,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{{Algorithm: m.digest}},
		EncapContentInfo: EncapsulatedContentInfo{EContentType: m.contentType, EContent: m.content},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: certificate.Raw},
		SignerInfos:      []SignerInfo{signer},
	}
}

// encode returns the DER ContentInfo that holds signed.
func encode(t *testing.T, signed *SignedData) []byte {
	t.Helper()
	return mustMarshal(t, ContentInfo{
		ContentType: OIDSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: mustMarshal(t, *signed)},
	})
}

func TestSignedData_VerifiesAndRefuses(t *testing.T) {
	ecKey, ecCertificate := newSigner(t, newECDSAKey(t))
	rsaKey, rsaCertificate := newSigner(t, newRSAKey(t))
	_, otherEC := newSigner(t, newECDSAKey(t))
	_, otherRSA := newSigner(t, newRSAKey(t))

	tstInfo := []byte("the content of a timestamp token")
	document := []byte(`{"nonce":"0123456789"}`)
	// The first shape signs attributes. The second signs its id-data content and
	// gives a signature algorithm as its digest.
	token := message{
		contentType: oidTSTInfo, content: tstInfo, digest: OIDSHA256, signature: OIDECDSAWithSHA256,
		attributes: attributesOf(t, oidTSTInfo, tstInfo),
	}
	azure := message{contentType: OIDData, content: document, digest: OIDSHA256WithRSA, signature: OIDRSAEncryption}

	shapes := []struct {
		name        string
		message     message
		key         crypto.Signer
		certificate *x509.Certificate
		other       *x509.Certificate
		opts        VerifyOptions
	}{
		{name: "timestamp token", message: token, key: ecKey, certificate: ecCertificate, other: otherEC},
		{name: "Azure-shaped document", message: azure, key: rsaKey, certificate: rsaCertificate, other: otherRSA, opts: VerifyOptions{RSASignatureAsDigest: true}},
	}
	for _, shape := range shapes {
		tests := []struct {
			name  string
			alter func(s *SignedData)
			want  error
		}{
			{name: "as signed", alter: func(*SignedData) {}},
			{name: "signer named by key identifier", alter: func(s *SignedData) {
				s.SignerInfos[0].SID = asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: shape.certificate.SubjectKeyId}
			}},
			{name: "altered signature", want: ErrSignatureInvalid, alter: func(s *SignedData) {
				s.SignerInfos[0].Signature[len(s.SignerInfos[0].Signature)-1] ^= 1
			}},
			{name: "altered content", want: ErrSignatureInvalid, alter: func(s *SignedData) {
				s.EncapContentInfo.EContent = append(slices.Clone(s.EncapContentInfo.EContent), ' ')
			}},
			{name: "other digest algorithm", want: ErrSignatureInvalid, alter: func(s *SignedData) {
				s.SignerInfos[0].DigestAlgorithm.Algorithm = OIDSHA512
			}},
			{name: "certificate of another key", want: ErrSignatureInvalid, alter: func(s *SignedData) {
				s.Certificates.Bytes = shape.other.Raw
			}},
			{name: "altered certificate", want: ErrMalformed, alter: func(s *SignedData) {
				s.Certificates.Bytes = shape.certificate.Raw[:len(shape.certificate.Raw)-1]
			}},
			{name: "no certificate", want: ErrMalformed, alter: func(s *SignedData) {
				s.Certificates = asn1.RawValue{}
			}},
			{name: "no certificate for the key identifier", want: ErrMalformed, alter: func(s *SignedData) {
				s.SignerInfos[0].SID = asn1.RawValue{Class: asn1.ClassContextSpecific, Bytes: []byte("another key")}
			}},
			{name: "no signer", want: ErrMalformed, alter: func(s *SignedData) { s.SignerInfos = nil }},
			{name: "two signers", want: ErrMalformed, alter: func(s *SignedData) {
				s.SignerInfos = append(s.SignerInfos, s.SignerInfos[0])
			}},
			{name: "SHA-1 digest", want: ErrUnsupportedAlgorithm, alter: func(s *SignedData) {
				s.SignerInfos[0].DigestAlgorithm.Algorithm = oidSHA1
			}},
			{name: "unknown signature algorithm", want: ErrUnsupportedAlgorithm, alter: func(s *SignedData) {
				s.SignerInfos[0].SignatureAlgorithm.Algorithm = oidSHA1
			}},
		}
		for _, tt := range tests {
			t.Run(shape.name+"/"+tt.name, func(t *testing.T) {
				signed := shape.message.sign(t, shape.key, shape.certificate)
				tt.alter(signed)
				checkVerify(t, encode(t, signed), shape.opts, shape.certificate, shape.message.content, tt.want)
			})
		}
	}
}

// checkVerify parses and verifies der and checks the outcome: want, or, when
// it is nil, content signed by certificate.
func checkVerify(t *testing.T, der []byte, opts VerifyOptions, certificate *x509.Certificate, content []byte, want error) {
	t.Helper()
	parsed, err := Parse(der)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	signer, certificates, err := parsed.Verify(opts)
	if !errors.Is(err, want) {
		t.Fatalf("Verify = %v, want %v", err, want)
	}
	if want != nil {
		if signer != nil || certificates != nil {
			t.Error("a refused message yields a certificate")
		}
		return
	}
	if !signer.Equal(certificate) || len(certificates) != 1 {
		t.Errorf("signer = %v of %d certificates", signer.Subject, len(certificates))
	}
	if !bytes.Equal(parsed.EncapContentInfo.EContent, content) {
		t.Errorf("content = %q, want %q", parsed.EncapContentInfo.EContent, content)
	}
}

func TestSignedData_SignedAttributes(t *testing.T) {
	key, certificate := newSigner(t, newECDSAKey(t))
	content := []byte("content")
	bound := func(contentType asn1.ObjectIdentifier) []Attribute { return attributesOf(t, contentType, content) }
	twice := bound(oidTSTInfo)
	twice[1].Values = append(twice[1].Values, twice[1].Values[0])

	tests := []struct {
		name        string
		contentType asn1.ObjectIdentifier
		attributes  []Attribute
		want        error
	}{
		{name: "id-data with attributes", contentType: OIDData, attributes: bound(OIDData)},
		{name: "none on another content type", contentType: oidTSTInfo, want: ErrMalformed},
		{name: "other content type", contentType: oidTSTInfo, attributes: bound(OIDData), want: ErrMalformed},
		{name: "digest of other content", contentType: oidTSTInfo, attributes: attributesOf(t, oidTSTInfo, []byte("other")), want: ErrSignatureInvalid},
		{name: "no message digest", contentType: oidTSTInfo, attributes: bound(oidTSTInfo)[:1], want: ErrMalformed},
		{name: "no content type", contentType: oidTSTInfo, attributes: bound(oidTSTInfo)[1:], want: ErrMalformed},
		{name: "message digest with two values", contentType: oidTSTInfo, attributes: twice, want: ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signed := message{
				contentType: tt.contentType, content: content, digest: OIDSHA256, signature: OIDECDSAWithSHA256, attributes: tt.attributes,
			}.sign(t, key, certificate)
			checkVerify(t, encode(t, signed), VerifyOptions{}, certificate, content, tt.want)
		})
	}
}

// A signature algorithm in the place of a digest is refused unless the caller
// accepts it.
func TestSignedData_RSASignatureAsDigestIsAnOption(t *testing.T) {
	key, certificate := newSigner(t, newRSAKey(t))
	content := []byte("content")
	signed := message{contentType: OIDData, content: content, digest: OIDSHA256WithRSA, signature: OIDSHA256WithRSA}.sign(t, key, certificate)
	checkVerify(t, encode(t, signed), VerifyOptions{RSASignatureAsDigest: true}, certificate, content, nil)
	checkVerify(t, encode(t, signed), VerifyOptions{}, certificate, content, ErrUnsupportedAlgorithm)
}

func TestParse_Malformed(t *testing.T) {
	key, certificate := newSigner(t, newECDSAKey(t))
	valid := encode(t, message{contentType: OIDData, content: []byte("content"), digest: OIDSHA256, signature: OIDECDSAWithSHA256}.sign(t, key, certificate))
	null := asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: []byte{0x05, 0x00}}
	for name, der := range map[string][]byte{
		"empty":               nil,
		"not DER":             []byte("text"),
		"trailing data":       append(slices.Clone(valid), 0),
		"truncated":           valid[:len(valid)-1],
		"other content type":  mustMarshal(t, ContentInfo{ContentType: OIDData, Content: null}),
		"no SignedData in it": mustMarshal(t, ContentInfo{ContentType: OIDSignedData, Content: null}),
	} {
		t.Run(name, func(t *testing.T) {
			signed, err := Parse(der)
			if !errors.Is(err, ErrMalformed) || signed != nil {
				t.Errorf("Parse = %v, %v, want %v", signed, err, ErrMalformed)
			}
		})
	}
}
