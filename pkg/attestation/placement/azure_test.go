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

package placement

import (
	"bytes"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/cms"
)

// testAzureNonce is the document nonce for testNonce, worked out apart from
// the code under test.
const testAzureNonce = "2835743479"

// azureCert is a certificate and its key.
type azureCert struct {
	key  *rsa.PrivateKey
	cert *x509.Certificate
}

// newAzureCert issues a certificate for a new key of bits, signed by parent or,
// when parent is nil, by itself.
func newAzureCert(t *testing.T, name string, bits int, parent *azureCert, mutate func(*x509.Certificate)) *azureCert {
	t.Helper()
	key := newRSAKey(t, bits)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    testNow.Add(-24 * time.Hour),
		NotAfter:     testNow.Add(24 * time.Hour),
	}
	mutate(template)
	issuer, issuerKey := template, key
	if parent != nil {
		issuer, issuerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return &azureCert{key: key, cert: cert}
}

func authority(c *x509.Certificate) {
	c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCertSign
}

func documentSigner(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageDigitalSignature }

func rootsPEM(certs ...*azureCert) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.cert.Raw})...)
	}
	return out
}

// azureKeys is a cache that holds roots as Azure's, valid for an hour.
func azureKeys(t *testing.T, roots ...*azureCert) *Keys {
	t.Helper()
	keys := NewKeys()
	if err := keys.Put(ProviderAzure, rootsPEM(roots...), testNow.Add(time.Hour)); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return keys
}

// azureContent is a document's content with the given nonce and times.
func azureContent(nonce string, created, expires time.Time) string {
	return `{"nonce":"` + nonce + `","sku":"example","timeStamp":{"createdOn":"` + created.Format(azureTimeLayout) +
		`","expiresOn":"` + expires.Format(azureTimeLayout) + `"},"vmId":"00000000-0000-0000-0000-000000000000"}`
}

func derOf(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return der
}

// azureSignedData is content signed by signer, with the signer's certificate
// and more in it.
func azureSignedData(t *testing.T, content string, signer *azureCert, more ...*azureCert) *cms.SignedData {
	t.Helper()
	digest := sha256.Sum256([]byte(content))
	signature, err := rsa.SignPKCS1v15(rand.Reader, signer.key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	raw := slices.Clone(signer.cert.Raw)
	for _, c := range more {
		raw = append(raw, c.cert.Raw...)
	}
	algorithm := pkix.AlgorithmIdentifier{Algorithm: cms.OIDSHA256WithRSA, Parameters: asn1.NullRawValue}
	return &cms.SignedData{
		Version:          1,
		DigestAlgorithms: []pkix.AlgorithmIdentifier{algorithm},
		EncapContentInfo: cms.EncapsulatedContentInfo{EContentType: cms.OIDData, EContent: []byte(content)},
		Certificates:     asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: raw},
		SignerInfos: []cms.SignerInfo{{
			Version: 1,
			SID: asn1.RawValue{FullBytes: derOf(t, cms.IssuerAndSerialNumber{
				Issuer: asn1.RawValue{FullBytes: signer.cert.RawIssuer}, SerialNumber: signer.cert.SerialNumber,
			})},
			DigestAlgorithm:    algorithm,
			SignatureAlgorithm: pkix.AlgorithmIdentifier{Algorithm: cms.OIDRSAEncryption, Parameters: asn1.NullRawValue},
			Signature:          signature,
		}},
	}
}

// azureDoc is the document that holds signed.
func azureDoc(t *testing.T, signed *cms.SignedData) Document {
	t.Helper()
	return Document{Provider: ProviderAzure, Document: derOf(t, cms.ContentInfo{
		ContentType: cms.OIDSignedData,
		Content:     asn1.RawValue{Class: asn1.ClassContextSpecific, IsCompound: true, Bytes: derOf(t, *signed)},
	})}
}

// The wanted digits are those of the digest's integer value, computed with
// another implementation.
func TestAzureNonce_KnownAnswers(t *testing.T) {
	for nonce, want := range map[string]string{"abc": "8434236848", string(testNonce): testAzureNonce} {
		if got := azureNonce([]byte(nonce)); got != want {
			t.Errorf("azureNonce(%q) = %s, want %s", nonce, got, want)
		}
	}
}

func TestVerifyAzure_SignedDocumentYieldsProvider(t *testing.T) {
	root := newAzureCert(t, "root", 2048, nil, authority)
	intermediate := newAzureCert(t, "intermediate", 2048, root, authority)
	direct := newAzureCert(t, "signer", 2048, root, documentSigner)
	below := newAzureCert(t, "signer below", 2048, intermediate, documentSigner)
	noUsage := newAzureCert(t, "signer without usage", 2048, root, func(*x509.Certificate) {})
	other := newAzureCert(t, "other root", 2048, nil, authority)
	content := azureContent(testAzureNonce, testNow, testNow.Add(time.Hour))
	ahead := azureContent(testAzureNonce, testNow.Add(azureClockSkew), testNow.Add(time.Hour))

	tests := []struct {
		name   string
		signed *cms.SignedData
		keys   *Keys
	}{
		{name: "signer under the root", signed: azureSignedData(t, content, direct), keys: azureKeys(t, root)},
		{name: "one of two roots", signed: azureSignedData(t, content, direct), keys: azureKeys(t, other, root)},
		{name: "intermediate in the document", signed: azureSignedData(t, content, below, intermediate), keys: azureKeys(t, root)},
		{name: "intermediate among the roots", signed: azureSignedData(t, content, below), keys: azureKeys(t, root, intermediate)},
		{name: "no key usage stated", signed: azureSignedData(t, content, noUsage), keys: azureKeys(t, root)},
		{name: "signer's clock at the skew limit", signed: azureSignedData(t, ahead, direct), keys: azureKeys(t, root)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(azureDoc(t, tt.signed), testNonce, tt.keys, testNow)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if want := (Claims{InfrastructureProvider: "azure"}); got != want {
				t.Errorf("claims = %+v, want %+v", got, want)
			}
		})
	}
}

func TestVerifyAzure_Refusals(t *testing.T) {
	root := newAzureCert(t, "root", 2048, nil, authority)
	other := newAzureCert(t, "root", 2048, nil, authority)
	intermediate := newAzureCert(t, "intermediate", 2048, root, authority)
	signer := newAzureCert(t, "signer", 2048, root, documentSigner)
	keys := azureKeys(t, root)
	later := testNow.Add(time.Hour)
	content := azureContent(testAzureNonce, testNow, later)

	issued := func(parent *azureCert, bits int, mutate func(*x509.Certificate)) Document {
		return azureDoc(t, azureSignedData(t, content, newAzureCert(t, "signer", bits, parent, mutate)))
	}
	signed := func(content string) Document { return azureDoc(t, azureSignedData(t, content, signer)) }
	altered := func(alter func(*cms.SignedData)) Document {
		s := azureSignedData(t, content, signer)
		alter(s)
		return azureDoc(t, s)
	}
	replaced := func(old, repl string) Document { return signed(strings.Replace(content, old, repl, 1)) }
	valid := signed(content)
	expired := NewKeys()
	if err := expired.Put(ProviderAzure, rootsPEM(root), testNow); err != nil {
		t.Fatalf("Put: %v", err)
	}

	tests := []struct {
		name  string
		doc   Document
		nonce []byte
		keys  *Keys
		want  error
		text  string
	}{
		{name: "other chain", doc: issued(other, 2048, documentSigner), want: ErrForged, text: "signer certificate"},
		{name: "self-signed signer", doc: issued(nil, 2048, documentSigner), want: ErrForged, text: "signer certificate"},
		{name: "intermediate missing", doc: issued(intermediate, 2048, documentSigner), want: ErrForged, text: "signer certificate"},
		{name: "expired signer certificate", doc: issued(root, 2048, func(c *x509.Certificate) { c.NotAfter = testNow.Add(-time.Second) }), want: ErrForged, text: "expired"},
		{name: "signer certificate for another use", doc: issued(root, 2048, func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyEncipherment }), want: ErrForged, text: "key usage"},
		{name: "1024-bit signer key", doc: issued(root, 1024, documentSigner), want: ErrForged, text: "1024 bits"},
		{name: "altered content", doc: altered(func(s *cms.SignedData) {
			s.EncapContentInfo.EContent = bytes.Replace(s.EncapContentInfo.EContent, []byte("example"), []byte("changed"), 1)
		}), want: ErrForged, text: "does not verify"},
		{name: "altered signature", doc: altered(func(s *cms.SignedData) { s.SignerInfos[0].Signature[0] ^= 1 }), want: ErrForged, text: "does not verify"},
		{name: "SHA-1 digest", doc: altered(func(s *cms.SignedData) {
			s.SignerInfos[0].DigestAlgorithm.Algorithm = asn1.ObjectIdentifier{1, 3, 14, 3, 2, 26}
		}), want: ErrForged, text: "unsupported algorithm"},
		{name: "other nonce", doc: valid, nonce: []byte("another nonce"), want: ErrNonceMismatch},
		{name: "empty nonce", doc: signed(azureContent(azureNonce(nil), testNow, later)), nonce: []byte{}, want: ErrNonceMismatch},
		{name: "nonce of nine digits", doc: signed(azureContent(testAzureNonce[:9], testNow, later)), want: ErrNonceMismatch},
		{name: "nonce with more after it", doc: signed(azureContent(testAzureNonce+"0", testNow, later)), want: ErrNonceMismatch},
		{name: "no nonce", doc: replaced(`"nonce"`, `"other"`), want: ErrNonceMismatch},
		{name: "expired", doc: signed(azureContent(testAzureNonce, testNow.Add(-time.Hour), testNow)), want: ErrExpired, text: "expired at"},
		{name: "created in the future", doc: signed(azureContent(testAzureNonce, testNow.Add(azureClockSkew+time.Second), later)), want: ErrExpired, text: "created at"},
		{name: "no expiry", doc: replaced("expiresOn", "other"), want: ErrMalformed, text: "expiry"},
		{name: "no creation time", doc: replaced("createdOn", "other"), want: ErrMalformed, text: "creation time"},
		{name: "no keys held", doc: valid, keys: NewKeys(), want: ErrKeysUnavailable, text: "none held"},
		{name: "expired roots", doc: valid, keys: expired, want: ErrKeysUnavailable, text: "expired at"},
		{name: "oversized", doc: signed(content + strings.Repeat(" ", maxDocumentSize)), want: ErrMalformed, text: "over 65536 bytes"},
		{name: "empty document", doc: Document{Provider: ProviderAzure}, want: ErrMalformed, text: "empty"},
		{name: "not PKCS #7", doc: Document{Provider: ProviderAzure, Document: []byte("text")}, want: ErrMalformed},
		{name: "trailing data", doc: Document{Provider: ProviderAzure, Document: append(slices.Clone(valid.Document), 0)}, want: ErrMalformed, text: "trailing data"},
		{name: "other content type", doc: altered(func(s *cms.SignedData) { s.EncapContentInfo.EContentType = cms.OIDSignedData }), want: ErrMalformed, text: "content type"},
		{name: "no certificate", doc: altered(func(s *cms.SignedData) { s.Certificates = asn1.RawValue{} }), want: ErrMalformed, text: "no certificate"},
		{name: "content is not JSON", doc: signed("text"), want: ErrMalformed, text: "content"},
		{name: "no content", doc: altered(func(s *cms.SignedData) {
			s.EncapContentInfo.EContent = nil
			s.SignerInfos = azureSignedData(t, "", signer).SignerInfos
		}), want: ErrMalformed, text: "content"},
		{name: "detached signature", doc: Document{Provider: ProviderAzure, Document: valid.Document, Signature: []byte{1}}, want: ErrMalformed, text: "detached"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nonce, held := tt.nonce, tt.keys
			if nonce == nil {
				nonce = testNonce
			}
			if held == nil {
				held = keys
			}
			got, err := Verify(tt.doc, nonce, held, testNow)
			for _, reason := range []error{ErrForged, ErrNonceMismatch, ErrExpired, ErrKeysUnavailable, ErrMalformed, ErrUnknownProvider} {
				if is := errors.Is(err, reason); is != (reason == tt.want) {
					t.Errorf("errors.Is(%v, %v) = %v", err, reason, is)
				}
			}
			if err != nil && !strings.Contains(err.Error(), tt.text) {
				t.Errorf("error %q does not say %q", err, tt.text)
			}
			if got != (Claims{}) {
				t.Errorf("refused document yields claims %+v", got)
			}
		})
	}
}

func TestKeysPut_AzureRoots(t *testing.T) {
	root := newAzureCert(t, "root", 2048, nil, authority)
	valid := rootsPEM(root)
	refused := map[string][]byte{
		"empty":                   nil,
		"not PEM":                 []byte("text"),
		"text before":             append([]byte("text\n"), valid...),
		"text after":              append(slices.Clone(valid), "text"...),
		"truncated block":         valid[:len(valid)/2],
		"another kind of block":   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: root.cert.Raw}),
		"not a certificate in it": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("text")}),
		"not an authority":        append(slices.Clone(valid), rootsPEM(newAzureCert(t, "signer", 2048, root, documentSigner))...),
		"authority that signs no certificates": rootsPEM(newAzureCert(t, "root", 2048, nil, func(c *x509.Certificate) {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage = true, true, x509.KeyUsageCRLSign
		})),
		"1024-bit key": rootsPEM(newAzureCert(t, "root", 1024, nil, authority)),
	}
	content := azureContent(testAzureNonce, testNow, testNow.Add(time.Hour))
	doc := azureDoc(t, azureSignedData(t, content, newAzureCert(t, "signer", 2048, root, documentSigner)))
	for name, published := range refused {
		t.Run(name, func(t *testing.T) {
			keys := azureKeys(t, root)
			if err := keys.Put(ProviderAzure, published, testNow.Add(time.Hour)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("Put = %v, want %v", err, ErrMalformed)
			}
			if _, err := Verify(doc, testNonce, keys, testNow); err != nil {
				t.Errorf("a refused set changed the held roots: %v", err)
			}
		})
	}
}
