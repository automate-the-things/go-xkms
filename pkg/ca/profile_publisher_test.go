// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package ca

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"net"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const publisherName = "pkg.example.com"

// publisherSubject is the subject of a conforming publisher request.
var publisherSubject = pkix.Name{CommonName: publisherName}

func TestPublisher_SignsConformingCSR(t *testing.T) {
	c := setupTestCA(t)
	attrs, signer := boundSoftwareKey(t, c, "publisher-conforming")
	csr := codeSigningCSR(t, signer, &x509.CertificateRequest{
		Subject:  publisherSubject,
		DNSNames: []string{publisherName},
		ExtraExtensions: []pkix.Extension{
			requestedExtension(t, oidKeyUsageExt, digitalSignatureOnly),
			requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{oidKPCodeSigning}),
		},
	})

	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
		TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile(),
	})
	require.NoError(t, err)

	assert.Equal(t, publisherName, cert.Subject.CommonName)
	assert.Equal(t, []string{publisherName}, cert.DNSNames)
	assert.Empty(t, cert.EmailAddresses)
	assert.Empty(t, cert.IPAddresses)
	assert.Empty(t, cert.URIs)
	requireTenant(t, cert, testTenant)
	assert.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage)
	assert.False(t, cert.IsCA)
	assert.Equal(t, codeSigningDefaultLifetime, cert.NotAfter.Sub(cert.NotBefore))
}

func TestPublisher_IsBuiltIn(t *testing.T) {
	profile, err := NewDefaultProfileRegistry().Get(ProfileNamePublisher)
	require.NoError(t, err)
	assert.Equal(t, ProfileNamePublisher, profile.Name())
}

func TestPublisher_Refusals(t *testing.T) {
	c := setupTestCA(t)
	attrs, key := boundSoftwareKey(t, c, "publisher-refusals")
	tests := []struct {
		name string
		csr  *x509.CertificateRequest
		opts SignOptions
		want error
	}{
		{
			name: "no DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject},
			want: ErrPublisherName,
		},
		{
			name: "DNS name is not the common name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{"other.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "two DNS names",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName, "other.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "an email address beside the DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, EmailAddresses: []string{"a@example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "an IP address beside the DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, IPAddresses: []net.IP{net.ParseIP("192.0.2.1")}},
			want: ErrPublisherName,
		},
		{
			name: "a URI beside the DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, URIs: []*url.URL{{Scheme: "spiffe", Host: "t", Path: "/x"}}},
			want: ErrPublisherName,
		},
		{
			name: "an otherName the parsed CSR drops",
			csr: &x509.CertificateRequest{Subject: publisherSubject, ExtraExtensions: []pkix.Extension{{
				Id: oidSubjectAltNameExt,
				Value: publisherDER(t, []asn1.RawValue{
					{Class: asn1.ClassContextSpecific, Tag: generalNameTagDNS, Bytes: []byte(publisherName)},
					{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: publisherDER(t, asn1.ObjectIdentifier{1, 2, 3})},
				}),
			}}},
			want: ErrPublisherName,
		},
		{
			name: "wildcard name",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "*.example.com"}, DNSNames: []string{"*.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "upper-case name",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "Pkg.example.com"}, DNSNames: []string{"Pkg.example.com"}},
			want: ErrPublisherName,
		},
		{
			name: "subject carries an organization",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: publisherName, Organization: []string{"Example"}}, DNSNames: []string{publisherName}},
			want: ErrSubjectNotCommonNameOnly,
		},
		{
			name: "CSR requests a CA certificate",
			csr: &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, ExtraExtensions: []pkix.Extension{
				requestedExtension(t, oidBasicConstraintsExt, struct{ IsCA bool }{true}),
			}},
			want: ErrCARequestNotPermitted,
		},
		{
			name: "CSR requests serverAuth",
			csr: &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}, ExtraExtensions: []pkix.Extension{
				requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}}),
			}},
			want: ErrExtKeyUsageNotPermitted,
		},
		{
			name: "lifetime above the bound",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{Validity: codeSigningMaxLifetime + time.Hour},
			want: ErrValidityExceedsProfile,
		},
		{
			name: "caller adds a DNS name",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{SANS: &SubjectAlternativeNames{DNS: []string{"other.example.com"}}},
			want: ErrPublisherName,
		},
		{
			name: "caller adds serverAuth beside codeSigning",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{ExtraExtensions: []pkix.Extension{requestedExtension(t, oidExtKeyUsageExt,
				[]asn1.ObjectIdentifier{oidKPCodeSigning, {1, 3, 6, 1, 5, 5, 7, 3, 1}})}},
			want: ErrProfileExtensionOverride,
		},
		{
			name: "caller overrides key usage",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{ExtraExtensions: []pkix.Extension{requestedExtension(t, oidKeyUsageExt, digitalSignatureOnly)}},
			want: ErrProfileExtensionOverride,
		},
		{
			name: "caller overrides basic constraints",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{ExtraExtensions: []pkix.Extension{requestedExtension(t, oidBasicConstraintsExt, struct{ IsCA bool }{true})}},
			want: ErrProfileExtensionOverride,
		},
		{
			name: "caller adds a URI",
			csr:  &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}},
			opts: SignOptions{SANS: &SubjectAlternativeNames{URIs: []string{"spiffe://t/x"}}},
			want: ErrPublisherName,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			opts.TenantID = testTenant
			// The profile is applied as an issuance path holding the
			// dns-01 proof would apply it: what refuses each request is
			// the profile's own rule.
			opts.resolvedProfile = NewPublisherProfile()
			opts.BoundKey = attrs
			_, err := c.SignCSR(context.Background(), codeSigningCSR(t, key, tt.csr), &opts)
			require.ErrorIs(t, err, tt.want)
		})
	}
}

func TestPublisher_RefusesUndecodableSubjectAltName(t *testing.T) {
	profile := NewPublisherProfile().(CSRValidator)
	err := profile.ValidateCSR(&x509.CertificateRequest{
		Subject:    publisherSubject,
		DNSNames:   []string{publisherName},
		Extensions: []pkix.Extension{{Id: oidSubjectAltNameExt, Value: []byte{0xFF}}},
	})
	require.ErrorIs(t, err, ErrPublisherName)
}

func TestPublisher_TemplateRefusesEncodedSubjectAltName(t *testing.T) {
	profile := NewPublisherProfile().(TemplateValidator)
	err := profile.ValidateTemplate(&x509.Certificate{
		Subject:         pkix.Name{CommonName: publisherName, OrganizationalUnit: []string{testTenant}},
		DNSNames:        []string{publisherName},
		ExtraExtensions: []pkix.Extension{{Id: oidSubjectAltNameExt, Value: []byte{0x30, 0x00}}},
	})
	require.ErrorIs(t, err, ErrPublisherName)
}

func TestPublisher_BoundKey(t *testing.T) {
	c := setupTestCA(t)
	attrs, signer := boundSoftwareKey(t, c, "publisher-key")
	template := &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}}

	cert, err := c.SignCSR(context.Background(), codeSigningCSR(t, signer, template),
		&SignOptions{TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile()})
	require.NoError(t, err)
	want, err := x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	assert.Equal(t, want, cert.RawSubjectPublicKeyInfo)

	_, err = c.SignCSR(context.Background(), codeSigningCSR(t, newECKey(t, elliptic.P256()), template),
		&SignOptions{TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile()})
	require.ErrorIs(t, err, ErrBoundKeyMismatch)
}

// TestPublisher_ReservedForDNS01Proof: no public issuance path reaches the
// publisher profile, whatever the caller supplies: every path refuses it by
// its name, whatever the case, and by an alias resolving to it, a bound
// keystore key certifying a CSR that names the one name included (review
// finding 1 of go-xkms#3629: no caller-supplied name is proof of dns-01).
func TestPublisher_ReservedForDNS01Proof(t *testing.T) {
	c := setupTestCA(t)
	require.NoError(t, c.Profiles().Register("pub-alias", NewPublisherProfile()))
	attrs, signer := boundSoftwareKey(t, c, "publisher-reserved")
	template := &x509.CertificateRequest{Subject: publisherSubject, DNSNames: []string{publisherName}}
	csr := codeSigningCSR(t, signer, template)
	ctx := context.Background()

	for _, name := range []string{ProfileNamePublisher, " Publisher ", "pub-alias"} {
		t.Run("generic "+name, func(t *testing.T) {
			cert, err := c.SignCSR(ctx, csr, &SignOptions{TenantID: testTenant, Profile: name, BoundKey: attrs})
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
			assert.Nil(t, cert)

			cert, err = c.SignCSRRaw(ctx, csr, name, 0, testTenant)
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
			assert.Nil(t, cert)

			issued, err := c.IssueCertificateWithProfile(ctx, &CertificateRequest{
				TenantID: testTenant,
				Subject:  Subject{CommonName: publisherName},
				Valid:    365,
				KeyAttributes: &types.KeyAttributes{
					CN: "publisher-generated", StoreType: types.StoreSoftware, KeyType: types.KeyTypeTLS,
					KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
				},
			}, name)
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
			assert.Nil(t, issued)

			_, err = c.ProfileExtKeyUsage(name)
			require.ErrorIs(t, err, ErrPublisherProfileRefused)
		})
	}

	t.Run("control: the profile itself issues the request", func(t *testing.T) {
		cert, err := c.SignCSR(ctx, csr, &SignOptions{TenantID: testTenant, BoundKey: attrs, resolvedProfile: NewPublisherProfile()})
		require.NoError(t, err)
		assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}, cert.ExtKeyUsage)
	})
}

// publisherDER DER-encodes value.
func publisherDER(t *testing.T, value any) []byte {
	t.Helper()
	der, err := asn1.Marshal(value)
	require.NoError(t, err)
	return der
}
