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
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// oidKPServerAuth is id-kp-serverAuth, RFC 5280 section 4.2.1.12.
var oidKPServerAuth = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 1}

func TestDocumentSigning_SignsConformingCSR(t *testing.T) {
	c := setupTestCA(t)
	csr := codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "contract signer"},
		ExtraExtensions: []pkix.Extension{
			requestedExtension(t, oidKeyUsageExt, digitalSignatureOnly),
			requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{oidKPDocumentSigning}),
			requestedExtension(t, oidBasicConstraintsExt, struct{}{}),
		},
	})

	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: "document-signing"})
	require.NoError(t, err)

	assert.Equal(t, "contract signer", cert.Subject.CommonName)
	requireTenant(t, cert, testTenant)
	assert.Len(t, cert.Subject.Names, 2, "the common name and the tenant")
	assert.Equal(t, x509.KeyUsageDigitalSignature, cert.KeyUsage)
	assert.Empty(t, cert.ExtKeyUsage)
	assert.Equal(t, []asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 36}}, cert.UnknownExtKeyUsage)
	assert.True(t, cert.BasicConstraintsValid)
	assert.False(t, cert.IsCA)
	assert.Empty(t, cert.DNSNames)
	assert.Empty(t, cert.EmailAddresses)
	assert.Empty(t, cert.IPAddresses)
	assert.Empty(t, cert.URIs)
	assert.Equal(t, 365*24*time.Hour, cert.NotAfter.Sub(cert.NotBefore))
}

func TestDocumentSigning_IssuesAtTheLifetimeBound(t *testing.T) {
	c := setupTestCA(t)
	csr := codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "contract signer"},
	})

	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
		TenantID:     testTenant,
		Profile:      ProfileNameDocumentSigning,
		ValidityDays: 460,
	})
	require.NoError(t, err)
	assert.Equal(t, 460*24*time.Hour, cert.NotAfter.Sub(cert.NotBefore))
}

func TestDocumentSigning_Refusals(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	cnOnly := pkix.Name{CommonName: "contract signer"}
	requesting := func(extension pkix.Extension) *x509.CertificateRequest {
		return &x509.CertificateRequest{Subject: cnOnly, ExtraExtensions: []pkix.Extension{extension}}
	}

	tests := []struct {
		name string
		csr  *x509.CertificateRequest
		opts SignOptions
		want error
	}{
		{
			name: "subject carries an organization",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "contract signer", Organization: []string{"Example"}}},
			want: ErrSubjectNotCommonNameOnly,
		},
		{
			name: "subject carries an organizational unit",
			csr:  &x509.CertificateRequest{Subject: pkix.Name{CommonName: "contract signer", OrganizationalUnit: []string{"Legal"}}},
			want: ErrSubjectNotCommonNameOnly,
		},
		{
			name: "subject carries two common names",
			csr: &x509.CertificateRequest{Subject: pkix.Name{CommonName: "contract signer", ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: oidAttributeCommonName, Value: "contract signer"},
				{Type: oidAttributeCommonName, Value: "second signer"},
			}}},
			want: ErrSubjectNotCommonNameOnly,
		},
		{
			name: "subject is empty",
			csr:  &x509.CertificateRequest{},
			want: ErrSubjectNotCommonNameOnly,
		},
		{
			name: "CSR requests an email address",
			csr:  &x509.CertificateRequest{Subject: cnOnly, EmailAddresses: []string{"signer@example.com"}},
			want: ErrSubjectAltNameNotPermitted,
		},
		{
			name: "CSR requests a CA certificate",
			csr:  requesting(requestedExtension(t, oidBasicConstraintsExt, struct{ IsCA bool }{true})),
			want: ErrCARequestNotPermitted,
		},
		{
			name: "CSR requests keyEncipherment",
			csr:  requesting(requestedExtension(t, oidKeyUsageExt, asn1.BitString{Bytes: []byte{0xA0}, BitLength: 3})),
			want: ErrKeyUsageNotPermitted,
		},
		{
			name: "CSR requests codeSigning",
			csr:  requesting(requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{oidKPCodeSigning})),
			want: ErrExtKeyUsageNotPermitted,
		},
		{
			name: "CSR requests documentSigning beside serverAuth",
			csr:  requesting(requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{oidKPDocumentSigning, oidKPServerAuth})),
			want: ErrExtKeyUsageNotPermitted,
		},
		{
			name: "CSR extended key usage does not decode",
			csr:  requesting(pkix.Extension{Id: oidExtKeyUsageExt, Value: []byte{0x01}}),
			want: ErrExtKeyUsageNotPermitted,
		},
		{
			name: "lifetime above the bound",
			csr:  &x509.CertificateRequest{Subject: cnOnly},
			opts: SignOptions{Validity: 460*24*time.Hour + time.Hour},
			want: ErrValidityExceedsProfile,
		},
		{
			name: "day count above the bound",
			csr:  &x509.CertificateRequest{Subject: cnOnly},
			opts: SignOptions{ValidityDays: 461},
			want: ErrValidityExceedsProfile,
		},
		{
			name: "caller adds subject alternative names",
			csr:  &x509.CertificateRequest{Subject: cnOnly},
			opts: SignOptions{SANS: &SubjectAlternativeNames{DNS: []string{"signer.example.com"}}},
			want: ErrSubjectAltNameNotPermitted,
		},
		{
			name: "caller adds a subject attribute",
			csr:  &x509.CertificateRequest{Subject: cnOnly},
			opts: SignOptions{Subject: &Subject{Organization: "Example"}},
			want: ErrSubjectNotCommonNameOnly,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := tt.opts
			opts.Profile = ProfileNameDocumentSigning
			opts.TenantID = testTenant
			_, err := c.SignCSR(context.Background(), codeSigningCSR(t, key, tt.csr), &opts)
			require.ErrorIs(t, err, tt.want)
		})
	}
}

// The code-signing profile's own check is untouched: it still refuses the
// document-signing usage.
func TestCodeSigning_RefusesDocumentSigningUsage(t *testing.T) {
	c := setupTestCA(t)
	csr := codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{
		Subject:         pkix.Name{CommonName: "firmware signer"},
		ExtraExtensions: []pkix.Extension{requestedExtension(t, oidExtKeyUsageExt, []asn1.ObjectIdentifier{oidKPDocumentSigning})},
	})
	_, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameCodeSigning})
	require.ErrorIs(t, err, ErrExtKeyUsageNotPermitted)
}

// A template an issuing caller altered is refused: the encoder writes an
// extra extension in place of the one the profile sets.
func TestDocumentSigning_TemplateRefusals(t *testing.T) {
	profile := NewDocumentSigningProfile().(TemplateValidator)
	subject := pkix.Name{CommonName: "contract signer", OrganizationalUnit: []string{testTenant}}
	require.NoError(t, profile.ValidateTemplate(&x509.Certificate{Subject: subject}))

	extra := func(id asn1.ObjectIdentifier) *x509.Certificate {
		return &x509.Certificate{Subject: subject, ExtraExtensions: []pkix.Extension{{Id: id, Value: []byte{0x30, 0x00}}}}
	}
	for name, tt := range map[string]struct {
		template *x509.Certificate
		want     error
	}{
		"subjectAltName extension":   {extra(oidSubjectAltNameExt), ErrSubjectAltNameNotPermitted},
		"extKeyUsage extension":      {extra(oidExtKeyUsageExt), ErrProfileExtensionOverride},
		"keyUsage extension":         {extra(oidKeyUsageExt), ErrProfileExtensionOverride},
		"basicConstraints extension": {extra(oidBasicConstraintsExt), ErrProfileExtensionOverride},
		"CA certificate":             {&x509.Certificate{Subject: subject, IsCA: true}, ErrCARequestNotPermitted},
		"no tenant":                  {&x509.Certificate{Subject: pkix.Name{CommonName: "contract signer"}}, ErrSubjectNotCommonNameOnly},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorIs(t, profile.ValidateTemplate(tt.template), tt.want)
		})
	}
}

// A keypair request is refused as a CSR is, and leaves no certificate.
func TestDocumentSigning_KeypairRequestRefusals(t *testing.T) {
	c := setupTestCA(t)
	attrs, _ := boundSoftwareKey(t, c, "contract signer")
	for name, tt := range map[string]struct {
		change func(*CertificateRequest)
		want   error
	}{
		"CA":               {func(r *CertificateRequest) { r.IsCA = true }, ErrCARequestNotPermitted},
		"path length":      {func(r *CertificateRequest) { r.MaxPathLen = 1 }, ErrCARequestNotPermitted},
		"path length zero": {func(r *CertificateRequest) { r.MaxPathLenZero = true }, ErrCARequestNotPermitted},
		"key usage":        {func(r *CertificateRequest) { r.KeyUsage = x509.KeyUsageKeyEncipherment }, ErrKeyUsageNotPermitted},
		"extended key usage": {func(r *CertificateRequest) {
			r.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		}, ErrExtKeyUsageNotPermitted},
		"extension of its own": {func(r *CertificateRequest) {
			r.ExtraExtensions = []pkix.Extension{{Id: oidExtKeyUsageExt, Value: []byte{0x30, 0x00}}}
		}, ErrProfileExtensionOverride},
	} {
		t.Run(name, func(t *testing.T) {
			request := &CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: attrs.CN}, KeyAttributes: attrs}
			tt.change(request)
			_, err := c.IssueCertificateWithProfile(context.Background(), request, ProfileNameDocumentSigning)
			require.ErrorIs(t, err, tt.want)
		})
	}

	issued, err := c.IssueCertificateWithProfile(context.Background(),
		&CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: attrs.CN}, KeyAttributes: attrs}, ProfileNameDocumentSigning)
	require.NoError(t, err)
	assert.Equal(t, []asn1.ObjectIdentifier{oidKPDocumentSigning}, issued.Certificate.UnknownExtKeyUsage)
}

// A keypair request whose names the profile refuses is refused before a key is
// generated for it.
func TestDocumentSigning_RefusedNamesLeaveNoKey(t *testing.T) {
	c := setupTestCA(t)
	for name, tt := range map[string]struct {
		change func(*CertificateRequest)
		want   error
	}{
		"organization": {func(r *CertificateRequest) { r.Subject.Organization = "Example" }, ErrSubjectNotCommonNameOnly},
		"DNS name": {func(r *CertificateRequest) {
			r.SANS = &SubjectAlternativeNames{DNS: []string{"signer.example"}}
		}, ErrSubjectAltNameNotPermitted},
		"hardware module": {func(r *CertificateRequest) {
			r.SANS = &SubjectAlternativeNames{HardwareModuleName: &HardwareModuleInfo{}}
		}, ErrSubjectAltNameNotPermitted},
	} {
		t.Run(name, func(t *testing.T) {
			attrs := &types.KeyAttributes{
				CN:            "refused " + name,
				StoreType:     types.StoreSoftware,
				KeyType:       types.KeyTypeSigning,
				KeyAlgorithm:  x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			}
			request := &CertificateRequest{TenantID: testTenant, Subject: Subject{CommonName: attrs.CN}, KeyAttributes: attrs}
			tt.change(request)
			_, err := c.IssueCertificateWithProfile(context.Background(), request, ProfileNameDocumentSigning)
			require.ErrorIs(t, err, tt.want)
			_, err = c.keyStore.Signer(context.Background(), attrs)
			require.Error(t, err, "the refused request left a key")
		})
	}
}

// The key service classifies a profile by these usages: document signing is
// no TLS profile.
func TestDocumentSigning_HasNoTLSUsage(t *testing.T) {
	usages, err := setupTestCA(t).ProfileExtKeyUsage(ProfileNameDocumentSigning)
	require.NoError(t, err)
	assert.Empty(t, usages)
}

// chainCert is one certificate of a hand-built chain and its key.
type chainCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// issueChainCert signs a certificate under issuer, or self-signs it when
// issuer is nil. change edits the template, which starts as a CA's when isCA
// is set and as a document-signing leaf's otherwise.
func issueChainCert(t *testing.T, name string, issuer *chainCert, isCA bool, change func(*x509.Certificate)) *chainCert {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
	}
	if isCA {
		template.IsCA = true
		template.KeyUsage = x509.KeyUsageCertSign
	} else {
		template.KeyUsage = x509.KeyUsageDigitalSignature
		template.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oidKPDocumentSigning}
	}
	if change != nil {
		change(template)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	parent, signer := template, crypto.Signer(key)
	if issuer != nil {
		parent, signer = issuer.cert, issuer.key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &chainCert{cert: cert, key: key}
}

func TestVerifyDocumentSigningChain_Leaf(t *testing.T) {
	root := issueChainCert(t, "root", nil, true, nil)
	roots := BuildCertPool(root.cert)
	usage := func(usages ...x509.ExtKeyUsage) func(*x509.Certificate) {
		return func(c *x509.Certificate) { c.UnknownExtKeyUsage, c.ExtKeyUsage = nil, usages }
	}
	expired := func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }
	for name, tt := range map[string]struct {
		isCA   bool
		change func(*x509.Certificate)
		want   error
	}{
		"document signing":     {},
		"code signing":         {change: usage(x509.ExtKeyUsageCodeSigning), want: ErrNotDocumentSigning},
		"TLS server":           {change: usage(x509.ExtKeyUsageServerAuth), want: ErrNotDocumentSigning},
		"TLS client":           {change: usage(x509.ExtKeyUsageClientAuth), want: ErrNotDocumentSigning},
		"any usage":            {change: usage(x509.ExtKeyUsageAny), want: ErrNotDocumentSigning},
		"no usage":             {change: usage(), want: ErrNotDocumentSigning},
		"no digital signature": {change: func(c *x509.Certificate) { c.KeyUsage = x509.KeyUsageKeyAgreement }, want: ErrNotDocumentSigning},
		"CA": {isCA: true, change: func(c *x509.Certificate) {
			c.KeyUsage |= x509.KeyUsageDigitalSignature
			c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oidKPDocumentSigning}
		}, want: ErrNotDocumentSigning},
		"expired":       {change: expired, want: ErrCertificateExpired},
		"not yet valid": {change: func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }, want: ErrCertificateNotYetValid},
	} {
		t.Run(name, func(t *testing.T) {
			leaf := issueChainCert(t, "leaf", root, tt.isCA, tt.change)
			chains, err := VerifyDocumentSigningChain(leaf.cert, nil, roots)
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				assert.Nil(t, chains)
				return
			}
			require.NoError(t, err)
			require.Len(t, chains, 1)
			assert.True(t, chains[0][1].Equal(root.cert))
		})
	}
}

// crypto/x509 does not judge a usage it has no constant for, on an
// intermediate any more than on the leaf.
func TestVerifyDocumentSigningChain_Intermediate(t *testing.T) {
	root := issueChainCert(t, "root", nil, true, nil)
	roots := BuildCertPool(root.cert)
	for name, tt := range map[string]struct {
		change  func(*x509.Certificate)
		refused bool
		want    error
	}{
		"unrestricted":     {},
		"document signing": {change: func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{oidKPDocumentSigning} }},
		"any usage":        {change: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} }},
		"TLS only": {change: func(c *x509.Certificate) { c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth} },
			refused: true, want: ErrNotDocumentSigning},
		"another unknown usage only": {change: func(c *x509.Certificate) { c.UnknownExtKeyUsage = []asn1.ObjectIdentifier{OIDIPsecIKE} },
			refused: true, want: ErrNotDocumentSigning},
		"expired": {change: func(c *x509.Certificate) { c.NotAfter = time.Now().Add(-time.Minute) }, refused: true},
	} {
		t.Run(name, func(t *testing.T) {
			intermediate := issueChainCert(t, "intermediate", root, true, tt.change)
			leaf := issueChainCert(t, "leaf", intermediate, false, nil)
			chains, err := VerifyDocumentSigningChain(leaf.cert, []*x509.Certificate{intermediate.cert}, roots)
			if !tt.refused {
				require.NoError(t, err)
				assert.Len(t, chains, 1)
				return
			}
			require.Error(t, err)
			assert.Nil(t, chains)
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				return
			}
			var invalid x509.CertificateInvalidError
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, x509.Expired, invalid.Reason)
		})
	}
}

func TestVerifyDocumentSigningChain_Roots(t *testing.T) {
	root := issueChainCert(t, "root", nil, true, nil)
	leaf := issueChainCert(t, "leaf", root, false, nil)

	_, err := VerifyDocumentSigningChain(nil, nil, BuildCertPool(root.cert))
	require.ErrorIs(t, err, ErrInvalidCertificate)
	_, err = VerifyDocumentSigningChain(leaf.cert, nil, nil)
	require.ErrorIs(t, err, ErrRootNotFound)
	_, err = VerifyDocumentSigningChain(leaf.cert, nil, x509.NewCertPool())
	require.ErrorIs(t, err, ErrRootNotFound)

	// The issuing root is offered as an intermediate, never as an anchor.
	other := issueChainCert(t, "root", nil, true, nil)
	_, err = VerifyDocumentSigningChain(leaf.cert, []*x509.Certificate{root.cert}, BuildCertPool(other.cert))
	var unknown x509.UnknownAuthorityError
	require.ErrorAs(t, err, &unknown)
}

// Certificates the CA issued: each profile's is refused where another's
// usage is required.
func TestDocumentSigning_UsagesDoNotCross(t *testing.T) {
	c := setupTestCA(t)
	roots, err := c.CABundleCertPool()
	require.NoError(t, err)

	issue := func(profile string) *x509.Certificate {
		csr := codeSigningCSR(t, newECKey(t, elliptic.P256()), &x509.CertificateRequest{Subject: pkix.Name{CommonName: profile + " holder"}})
		cert, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: profile})
		require.NoError(t, err)
		return cert
	}

	document := issue(ProfileNameDocumentSigning)
	_, err = VerifyDocumentSigningChain(document, nil, roots)
	require.NoError(t, err)

	for profile, usage := range map[string]x509.ExtKeyUsage{
		ProfileNameCodeSigning: x509.ExtKeyUsageCodeSigning,
		"server":               x509.ExtKeyUsageServerAuth,
		"client":               x509.ExtKeyUsageClientAuth,
	} {
		t.Run(profile, func(t *testing.T) {
			required := &VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{usage}}
			other := issue(profile)
			_, err := VerifyWithOptions(other, required)
			require.NoError(t, err, "the profile's own usage")

			_, err = VerifyDocumentSigningChain(other, nil, roots)
			require.ErrorIs(t, err, ErrNotDocumentSigning)

			_, err = VerifyWithOptions(document, required)
			var invalid x509.CertificateInvalidError
			require.ErrorAs(t, err, &invalid)
			assert.Equal(t, x509.IncompatibleUsage, invalid.Reason)
		})
	}
}
