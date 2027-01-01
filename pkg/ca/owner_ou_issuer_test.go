package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// leafProfileBase holds the ProfileProvider methods the test profiles share:
// a leaf certificate for digital signatures.
type leafProfileBase struct{}

func (leafProfileBase) KeyUsage() x509.KeyUsage { return x509.KeyUsageDigitalSignature }

func (leafProfileBase) ExtKeyUsage() []x509.ExtKeyUsage {
	return []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
}

func (leafProfileBase) DefaultValidity() int { return 1 }

func applyLeaf(template *x509.Certificate) {
	template.IsCA = false
	template.KeyUsage = x509.KeyUsageDigitalSignature
	template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
}

// passthroughLeafProfile makes a leaf and leaves the subject as it is.
type passthroughLeafProfile struct{ leafProfileBase }

func (passthroughLeafProfile) Name() string { return "test-passthrough-leaf" }

func (passthroughLeafProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	return nil
}

// ouRewritingProfile replaces the stamped tenant OU with another tenant's.
type ouRewritingProfile struct{ leafProfileBase }

func (ouRewritingProfile) Name() string { return "test-ou-rewriting" }

func (ouRewritingProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	template.Subject.OrganizationalUnit = []string{"other-tenant"}
	return nil
}

// rawSubjectProfile leaves the stamped Subject alone but sets a RawSubject,
// which crypto/x509 writes instead, holding only a common name.
type rawSubjectProfile struct{ leafProfileBase }

func (rawSubjectProfile) Name() string { return "test-raw-subject" }

func (rawSubjectProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	raw, err := asn1.Marshal(pkix.Name{CommonName: "leaf"}.ToRDNSequence())
	if err != nil {
		return err
	}
	template.RawSubject = raw
	return nil
}

// fido2AttestationStubProfile carries the FIDO2 attestation profile name and
// sets the OU WebAuthn fixes for an attestation certificate.
// ouAppendingProfile keeps the stamped tenant OU first in the template and adds
// a shorter one, which DER sorts ahead of it in the certificate.
type ouAppendingProfile struct{ leafProfileBase }

func (ouAppendingProfile) Name() string { return "test-ou-appending" }

func (ouAppendingProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	template.Subject.OrganizationalUnit = append(template.Subject.OrganizationalUnit, "a")
	return nil
}

// extraNamesOUProfile leaves the stamped OU field alone but adds an OU through
// ExtraNames, which crypto/x509 writes in place of the field.
type extraNamesOUProfile struct{ leafProfileBase }

func (extraNamesOUProfile) Name() string { return "test-extra-names-ou" }

func (extraNamesOUProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	template.Subject.ExtraNames = append(template.Subject.ExtraNames,
		pkix.AttributeTypeAndValue{Type: oidAttributeOrganizationalUnit, Value: "other-tenant"})
	return nil
}

// unencodableSubjectProfile adds a subject attribute ASN.1 cannot encode.
type unencodableSubjectProfile struct{ leafProfileBase }

func (unencodableSubjectProfile) Name() string { return "test-unencodable-subject" }

func (unencodableSubjectProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	template.Subject.ExtraNames = append(template.Subject.ExtraNames,
		pkix.AttributeTypeAndValue{Type: oidAttributeCommonName, Value: make(chan int)})
	return nil
}

type fido2AttestationStubProfile struct{ leafProfileBase }

func (fido2AttestationStubProfile) Name() string { return ProfileNameFIDO2Attestation }

func (fido2AttestationStubProfile) Apply(template *x509.Certificate, _ *CertificateRequest) error {
	applyLeaf(template)
	template.Subject.OrganizationalUnit = []string{FIDO2AttestationCertificateOU}
	return nil
}

func newOwnerOUTestIssuer(t *testing.T) *Issuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &Issuer{Signer: key}
}

func ownerOUTestSpec(subject pkix.Name, profile ProfileProvider, request *CertificateRequest) *CertificateSpec {
	return &CertificateSpec{
		Serial:    big.NewInt(1),
		Subject:   subject,
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour),
		Profile:   profile,
		Request:   request,
	}
}

func tenantLeafSubject() pkix.Name {
	return pkix.Name{CommonName: "leaf", OrganizationalUnit: []string{"acme"}}
}

func TestIssuerTemplate_RefusesProfileThatDropsTenantOU(t *testing.T) {
	iss := newOwnerOUTestIssuer(t)
	spec := ownerOUTestSpec(tenantLeafSubject(), ouRewritingProfile{}, &CertificateRequest{TenantID: "acme"})

	cert, err := iss.Issue(rand.Reader, spec)
	assert.Nil(t, cert)
	assert.True(t, errors.Is(err, ErrOwnerOUMissing), "Issue: %v", err)

	template, err := iss.Template(spec)
	assert.Nil(t, template)
	assert.True(t, errors.Is(err, ErrOwnerOUMissing), "Template: %v", err)
}

func TestIssuerTemplate_RefusesRawSubjectWithoutTenantOU(t *testing.T) {
	iss := newOwnerOUTestIssuer(t)
	spec := ownerOUTestSpec(tenantLeafSubject(), rawSubjectProfile{}, &CertificateRequest{TenantID: "acme"})

	cert, err := iss.Issue(rand.Reader, spec)
	assert.Nil(t, cert)
	assert.True(t, errors.Is(err, ErrOwnerOUMissing), "Issue: %v", err)

	template, err := iss.Template(spec)
	assert.Nil(t, template)
	assert.True(t, errors.Is(err, ErrOwnerOUMissing), "Template: %v", err)
}

// TestIssuerTemplate_ChecksEncodedSubject covers templates whose Subject field
// names the tenant as OU[0] while the certificate encoded from it would not:
// the issuer judges the encoded subject and refuses them.
func TestIssuerTemplate_ChecksEncodedSubject(t *testing.T) {
	for _, tc := range []struct {
		name    string
		profile ProfileProvider
		want    error
	}{
		{"second OU sorts ahead of the tenant", ouAppendingProfile{}, ErrOwnerOUMissing},
		{"ExtraNames OU replaces the tenant", extraNamesOUProfile{}, ErrOwnerOUMissing},
		{"subject cannot be encoded", unencodableSubjectProfile{}, ErrInvalidCertificate},
	} {
		t.Run(tc.name, func(t *testing.T) {
			iss := newOwnerOUTestIssuer(t)
			spec := ownerOUTestSpec(tenantLeafSubject(), tc.profile, &CertificateRequest{TenantID: "acme"})

			cert, err := iss.Issue(rand.Reader, spec)
			assert.Nil(t, cert)
			assert.ErrorIs(t, err, tc.want, "Issue")

			template, err := iss.Template(spec)
			assert.Nil(t, template)
			assert.ErrorIs(t, err, tc.want, "Template")
		})
	}
}

func TestIssuerTemplate_TenantLeafWithTenantOUIssues(t *testing.T) {
	iss := newOwnerOUTestIssuer(t)
	spec := ownerOUTestSpec(tenantLeafSubject(), passthroughLeafProfile{}, &CertificateRequest{TenantID: "acme"})

	cert, err := iss.Issue(rand.Reader, spec)
	require.NoError(t, err)
	require.NotEmpty(t, cert.Subject.OrganizationalUnit)
	assert.Equal(t, "acme", cert.Subject.OrganizationalUnit[0])
}

func TestIssuerTemplate_ExemptKindsIssueWithoutTenantOU(t *testing.T) {
	t.Run("system root", func(t *testing.T) {
		iss := newOwnerOUTestIssuer(t)
		spec := ownerOUTestSpec(pkix.Name{CommonName: "System Root"}, NewCAProfile(), nil)

		cert, err := iss.Issue(rand.Reader, spec)
		require.NoError(t, err)
		assert.True(t, cert.IsCA)
	})

	t.Run("FIDO2 attestation", func(t *testing.T) {
		iss := newOwnerOUTestIssuer(t)
		spec := ownerOUTestSpec(tenantLeafSubject(), fido2AttestationStubProfile{}, &CertificateRequest{TenantID: "acme"})

		cert, err := iss.Issue(rand.Reader, spec)
		require.NoError(t, err)
		assert.Equal(t, []string{FIDO2AttestationCertificateOU}, cert.Subject.OrganizationalUnit)
	})
}

// TestIssuerTemplate_TenantCARequiresTenantOU pins the tenant CA case: a
// self-signed tenant root issued through the CA profile for a request naming
// the tenant is a tenant CA, not a system CA, so its subject must name the
// tenant as OU[0]. A subject that names the tenant only as O is refused.
func TestIssuerTemplate_TenantCARequiresTenantOU(t *testing.T) {
	request := func() *CertificateRequest {
		return &CertificateRequest{
			Subject:    Subject{CommonName: "Tenant Root CA", Organization: "acme", OrganizationalUnit: "acme"},
			TenantID:   "acme",
			IsCA:       true,
			MaxPathLen: 1,
		}
	}

	t.Run("with tenant OU", func(t *testing.T) {
		iss := newOwnerOUTestIssuer(t)
		subject := pkix.Name{CommonName: "Tenant Root CA", Organization: []string{"acme"}, OrganizationalUnit: []string{"acme"}}
		cert, err := iss.Issue(rand.Reader, ownerOUTestSpec(subject, NewCAProfile(), request()))
		require.NoError(t, err)
		assert.True(t, cert.IsCA)
		assert.Equal(t, []string{"acme"}, cert.Subject.OrganizationalUnit)
	})

	t.Run("tenant only as O", func(t *testing.T) {
		iss := newOwnerOUTestIssuer(t)
		subject := pkix.Name{CommonName: "Tenant Root CA", Organization: []string{"acme"}}
		req := request()
		req.Subject.OrganizationalUnit = ""
		cert, err := iss.Issue(rand.Reader, ownerOUTestSpec(subject, NewCAProfile(), req))
		require.ErrorIs(t, err, ErrOwnerOUMissing)
		assert.Nil(t, cert)
	})
}

func TestIssuerTemplate_NoTenantRequestIsUnchecked(t *testing.T) {
	iss := newOwnerOUTestIssuer(t)
	spec := ownerOUTestSpec(pkix.Name{CommonName: "leaf"}, passthroughLeafProfile{}, nil)

	cert, err := iss.Issue(rand.Reader, spec)
	require.NoError(t, err)
	assert.Empty(t, cert.Subject.OrganizationalUnit)
}
