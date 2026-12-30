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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

const (
	testRegion      = "us-west-2"
	testOtherRegion = "eu-central-1"
)

// awsDocument is an instance identity document in the shape AWS documents.
const awsDocument = `{
  "accountId" : "000000000000",
  "architecture" : "x86_64",
  "availabilityZone" : "us-west-2b",
  "billingProducts" : null,
  "imageId" : "ami-00000000",
  "instanceId" : "i-00000000000000000",
  "instanceType" : "m5.large",
  "pendingTime" : "2026-01-01T00:00:00Z",
  "privateIp" : "192.0.2.1",
  "region" : "us-west-2",
  "version" : "2017-09-30"
}`

// awsCertificate is a self-signed certificate of key, valid from start to end,
// as a PEM block that names region.
func awsCertificate(t *testing.T, region string, key crypto.Signer, start, end time.Time) []byte {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{Organization: []string{"example"}},
		NotBefore:    start,
		NotAfter:     end,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	block := &pem.Block{Type: "CERTIFICATE", Bytes: der}
	if region != "" {
		block.Headers = map[string]string{"Region": region}
	}
	return pem.EncodeToMemory(block)
}

// currentAWSCertificate is awsCertificate with a validity around testNow.
func currentAWSCertificate(t *testing.T, region string, key crypto.Signer) []byte {
	t.Helper()
	return awsCertificate(t, region, key, testNow.Add(-time.Hour), testNow.Add(time.Hour))
}

// awsKeys is a cache that holds certs as AWS's until expires.
func awsKeys(t *testing.T, expires time.Time, certs ...[]byte) *Keys {
	t.Helper()
	keys := NewKeys()
	if err := keys.Put(ProviderAWS, bytes.Join(certs, nil), expires); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return keys
}

// signAWS is document with its detached RSA-SHA256 signature by key.
func signAWS(t *testing.T, key *rsa.PrivateKey, document string) Document {
	t.Helper()
	digest := sha256.Sum256([]byte(document))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return Document{Provider: ProviderAWS, Document: []byte(document), Signature: signature}
}

func TestVerifyAWS_SignedDocumentYieldsRegionAndZone(t *testing.T) {
	key, other := newRSAKey(t, 2048), newRSAKey(t, 2048)
	keys := awsKeys(t, testNow.Add(time.Hour),
		currentAWSCertificate(t, testRegion, key), currentAWSCertificate(t, testOtherRegion, other))
	tests := []struct {
		name     string
		key      *rsa.PrivateKey
		document string
		want     Claims
	}{
		{"as documented", key, awsDocument, Claims{InfrastructureProvider: "aws", Region: testRegion, Zone: "us-west-2b"}},
		{"second region of the set", other, `{"region":"eu-central-1","availabilityZone":"eu-central-1a"}`,
			Claims{InfrastructureProvider: "aws", Region: testOtherRegion, Zone: "eu-central-1a"}},
		{"no zone stated", key, `{"region":"us-west-2"}`, Claims{InfrastructureProvider: "aws", Region: testRegion}},
		{"null zone", key, `{"region":"us-west-2","availabilityZone":null}`, Claims{InfrastructureProvider: "aws", Region: testRegion}},
		{"zone under a name in other case", key, `{"region":"us-west-2","AvailabilityZone":"us-west-2b"}`,
			Claims{InfrastructureProvider: "aws", Region: testRegion}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Verify(signAWS(t, tt.key, tt.document), testNonce, keys, testNow)
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if got != tt.want {
				t.Errorf("claims = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestVerifyAWS_Refusals(t *testing.T) {
	key, other := newRSAKey(t, 2048), newRSAKey(t, 2048)
	later := testNow.Add(time.Hour)
	cert := currentAWSCertificate(t, testRegion, key)
	keys := awsKeys(t, later, cert, currentAWSCertificate(t, testOtherRegion, other))
	valid := signAWS(t, key, awsDocument)

	altered := func(old, replacement string) Document {
		return Document{Provider: ProviderAWS, Document: []byte(strings.Replace(awsDocument, old, replacement, 1)), Signature: valid.Signature}
	}
	flipped := bytes.Clone(valid.Signature)
	flipped[len(flipped)-1] ^= 1
	digest := sha512.Sum512(valid.Document)
	sha512Signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA512, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	withSignature := func(signature []byte) Document {
		return Document{Provider: ProviderAWS, Document: valid.Document, Signature: signature}
	}

	tests := []struct {
		name string
		doc  Document
		keys *Keys
		want error
		text string
	}{
		{name: "other key", doc: signAWS(t, newRSAKey(t, 2048), awsDocument), want: ErrForged, text: testRegion},
		{name: "key of another held region", doc: signAWS(t, other, awsDocument), want: ErrForged, text: testRegion},
		{name: "only another region's certificate held", doc: valid, keys: awsKeys(t, later, currentAWSCertificate(t, testOtherRegion, key)),
			want: ErrKeysUnavailable, text: `no certificate of region "us-west-2"`},
		{name: "altered zone", doc: altered("us-west-2b", "us-west-2c"), want: ErrForged},
		{name: "altered region", doc: altered(`"us-west-2"`, `"eu-central-1"`), want: ErrForged, text: testOtherRegion},
		{name: "altered white space", doc: altered(" : ", ": "), want: ErrForged},
		{name: "altered signature", doc: withSignature(flipped), want: ErrForged},
		{name: "truncated signature", doc: withSignature(valid.Signature[1:]), want: ErrForged},
		{name: "signature over a SHA-512 digest", doc: withSignature(sha512Signature), want: ErrForged},
		{name: "no signature", doc: withSignature(nil), want: ErrMalformed, text: "detached signature"},
		{name: "empty key cache", doc: valid, keys: NewKeys(), want: ErrKeysUnavailable, text: "none held"},
		{name: "keys of another provider alone", doc: valid, keys: gcpKeys(t, key), want: ErrKeysUnavailable, text: "none held"},
		{name: "expired key set", doc: valid, keys: awsKeys(t, testNow, cert), want: ErrKeysUnavailable, text: "expired at"},
		{name: "certificate expired", doc: valid,
			keys: awsKeys(t, later, awsCertificate(t, testRegion, key, testNow.Add(-time.Hour), testNow.Add(-time.Second))),
			want: ErrKeysUnavailable, text: "is valid from"},
		{name: "certificate not valid yet", doc: valid,
			keys: awsKeys(t, later, awsCertificate(t, testRegion, key, testNow.Add(time.Second), later)),
			want: ErrKeysUnavailable, text: "is valid from"},
		{name: "oversized document", doc: signAWS(t, key, awsDocument+strings.Repeat(" ", maxDocumentSize)), want: ErrMalformed, text: "over 65536 bytes"},
		{name: "empty document", doc: signAWS(t, key, ""), want: ErrMalformed, text: "empty"},
		{name: "not JSON", doc: signAWS(t, key, "text"), want: ErrMalformed, text: "AWS document"},
		{name: "not an object", doc: signAWS(t, key, `["us-west-2"]`), want: ErrMalformed, text: "AWS document"},
		{name: "text after the object", doc: signAWS(t, key, awsDocument+"{}"), want: ErrMalformed, text: "AWS document"},
		{name: "no region", doc: signAWS(t, key, `{"availabilityZone":"us-west-2b"}`), want: ErrMalformed, text: "names no region"},
		{name: "region is not a string", doc: signAWS(t, key, `{"region":1}`), want: ErrMalformed, text: "member region"},
		{name: "zone is not a string", doc: signAWS(t, key, `{"region":"us-west-2","availabilityZone":1}`), want: ErrMalformed, text: "member availabilityZone"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			held := tt.keys
			if held == nil {
				held = keys
			}
			got, err := Verify(tt.doc, testNonce, held, testNow)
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

func TestKeysPut_AWSRefusals(t *testing.T) {
	key := newRSAKey(t, 2048)
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	good := currentAWSCertificate(t, testRegion, key)
	other := currentAWSCertificate(t, testOtherRegion, key)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	header := map[string]string{"Region": testOtherRegion}
	tests := []struct {
		name      string
		published []byte
		text      string
	}{
		{"nothing", nil, "no certificate"},
		{"not PEM", []byte("text"), "not a PEM certificate"},
		{"text before a certificate", join([]byte("eu-central-1\n"), other), "not a PEM certificate"},
		{"text after the certificates", join(other, []byte("text")), "not a PEM certificate"},
		{"unreadable certificate before a good one",
			join([]byte("-----BEGIN CERTIFICATE-----\nRegion: eu-west-1\n\n*\n-----END CERTIFICATE-----\n"), other), "not a PEM certificate"},
		{"cut certificate before a good one", join(good[:len(good)/2], []byte("\n"), other), "not a PEM certificate"},
		{"other PEM type", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: header, Bytes: []byte{1}}), "not a PEM certificate"},
		{"not a certificate", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: header, Bytes: []byte{1}}), testOtherRegion},
		{"no region", join(other, currentAWSCertificate(t, "", key)), "no Region header"},
		{"elliptic-curve key", currentAWSCertificate(t, testOtherRegion, ec), "no RSA key"},
		{"1024-bit key", currentAWSCertificate(t, testOtherRegion, newRSAKey(t, 1024)), "1024-bit"},
		{"one region twice", join(other, currentAWSCertificate(t, testOtherRegion, newRSAKey(t, 2048))), "two certificates of region"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			keys := awsKeys(t, testNow.Add(time.Hour), good)
			err := keys.Put(ProviderAWS, tt.published, testNow.Add(time.Hour))
			if !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), tt.text) {
				t.Errorf("Put = %v, want %v that says %q", err, ErrMalformed, tt.text)
			}
			if _, err := Verify(signAWS(t, key, awsDocument), testNonce, keys, testNow); err != nil {
				t.Errorf("a refused set changed the held one: %v", err)
			}
		})
	}
}
