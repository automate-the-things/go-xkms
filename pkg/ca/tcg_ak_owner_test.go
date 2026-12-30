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

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// unrecordedCert returns a certificate this CA did not make, whose subject
// names cn and tenantID as an AK certificate of that tenant would.
func unrecordedCert(t *testing.T, cn, tenantID string) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	key := generateTestECDSAKey(t)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, OrganizationalUnit: []string{tenantID}},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// The organizational unit of a certificate the CA holds no record of proves no
// tenant: whoever made the certificate chose it.
func TestAKActivation_CertificateOfUnknownOwnerKept(t *testing.T) {
	const cn = "ak-unknown-owner"
	for name, arrange := range map[string]func(t *testing.T, ca *CA){
		"no claim on the name": func(*testing.T, *CA) {},
		"claim taken for another certificate": func(t *testing.T, ca *CA) {
			require.NoError(t, ca.claimAKName(context.Background(), cn, big.NewInt(7), nil, "tenant-a"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			ca, _ := newCAProcesses(t)
			imported := unrecordedCert(t, cn, "tenant-a")
			require.NoError(t, ca.certStore.StoreCertificate(imported))
			arrange(t, ca)

			cert, err := pendingAK(t, ca, "tenant-a", cn)()
			require.ErrorIs(t, err, ErrCertificateAlreadyExists)
			assert.Nil(t, cert)
			requireStoredAK(t, ca, imported)
		})
	}

	t.Run("virtual TPM", func(t *testing.T) {
		f := newVTPMAKFixture(t)
		imported := unrecordedCert(t, virtualAKCommonNamePrefix+f.ek.Subject.CommonName, vtpmTestTenant)
		require.NoError(t, f.ca.certStore.StoreCertificate(imported))
		ch, err := f.beginAK()
		require.NoError(t, err)
		cert, err := f.completeAK(t, ch)
		require.ErrorIs(t, err, ErrCertificateAlreadyExists)
		assert.Nil(t, cert)
		requireStoredAK(t, f.ca, imported)
	})
	t.Run("no store of records", func(t *testing.T) {
		ca, _ := newCAProcesses(t)
		ca.revocationStore = nil
		_, recorded, err := ca.storedCertificateOwner(context.Background(), cn, unrecordedCert(t, cn, "tenant-a"))
		require.NoError(t, err)
		assert.False(t, recorded)
	})
}

// callerSigned returns the completion of an AK activation whose certificate a
// signer of the caller signs, for which the CA keeps no tenant record.
func callerSigned(t *testing.T, ca *CA, tenantID, cn string) func() (*x509.Certificate, error) {
	t.Helper()
	key := generateTestECDSAKey(t)
	request := &CertificateRequest{
		TenantID:   tenantID,
		Subject:    Subject{CommonName: cn},
		Signer:     key,
		IssuerCert: createSelfSignedCACert(t, key),
	}
	pub := generateTestECDSAKey(t).Public()
	return func() (*x509.Certificate, error) {
		cert, err := ca.issueAKCertificate(context.Background(), request, pub)
		if err == nil {
			record, recordErr := ca.certTenantRecord(context.Background(), cert.SerialNumber)
			require.NoError(t, recordErr)
			require.Nil(t, record, "a caller-signed certificate has a tenant record")
		}
		return cert, err
	}
}

// The claim on the name is the only record of a caller-signed certificate's
// tenant: it lets that tenant renew, as often as it likes, and nobody else.
func TestAKActivation_CallerSignedCertificateRenewedByItsTenant(t *testing.T) {
	const cn = "ak-caller-signed"
	first, second := newCAProcesses(t)
	for _, ca := range []*CA{first, first, second, first} {
		cert, err := callerSigned(t, ca, "tenant-a", cn)()
		require.NoError(t, err)
		requireStoredAK(t, first, cert)

		_, err = callerSigned(t, second, "tenant-b", cn)()
		require.ErrorIs(t, err, ErrCertificateAlreadyExists)
		requireStoredAK(t, first, cert)
	}
}

// unwritableCertStore refuses to store a certificate.
type unwritableCertStore struct{ certstore.CertStore }

var errCertNotStored = errors.New("test: certificate not stored")

func (unwritableCertStore) StoreCertificate(*x509.Certificate) error { return errCertNotStored }

// The claim is taken before the certificate is stored, so after a failed write
// it is ahead of the stored certificate, which stays its tenant's.
func TestAKActivation_CallerSignedCertificateRenewedAfterFailedWrites(t *testing.T) {
	const cn = "ak-failed-write"
	ca, _ := newCAProcesses(t)
	held, err := callerSigned(t, ca, "tenant-a", cn)()
	require.NoError(t, err)

	working := ca.certStore
	ca.certStore = unwritableCertStore{working}
	for range 3 {
		_, err = callerSigned(t, ca, "tenant-a", cn)()
		require.ErrorIs(t, err, ErrStorageError)
	}
	ca.certStore = working
	requireStoredAK(t, ca, held)

	renewed, err := callerSigned(t, ca, "tenant-a", cn)()
	require.NoError(t, err)
	requireStoredAK(t, ca, renewed)
}

// Two processes of one tenant can store in the other order than they claimed.
func TestAKActivation_CallerSignedCertificateStoredAfterALaterClaim(t *testing.T) {
	const cn = "ak-late-store"
	first, second := newCAProcesses(t)
	working := first.certStore
	first.certStore = &beforeStoreCertStore{CertStore: working, hook: func() {
		_, err := callerSigned(t, second, "tenant-a", cn)()
		require.NoError(t, err)
	}}
	late, err := callerSigned(t, first, "tenant-a", cn)()
	require.NoError(t, err)
	requireStoredAK(t, second, late)

	renewed, err := callerSigned(t, second, "tenant-a", cn)()
	require.NoError(t, err)
	requireStoredAK(t, first, renewed)
}

// copyingProfile writes the names of the request into the template.
type copyingProfile struct{ ProfileProvider }

func (p copyingProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.ProfileProvider.Apply(template, request); err != nil {
		return err
	}
	template.Subject = request.Subject.ToPkixName()
	if request.SANS != nil {
		template.DNSNames = append(template.DNSNames, request.SANS.DNS...)
	}
	return nil
}

func TestAKActivation_ProfileCopiesNoNameOfTheCaller(t *testing.T) {
	f := newVTPMAKFixture(t)
	// The tenant's unit is there, so the owner check does not refuse the copy.
	f.request.Subject.OrganizationalUnit = vtpmTestTenant
	f.useAKProfile(t, func(profile ProfileProvider) ProfileProvider { return copyingProfile{profile} })

	cert := f.issueAK(t)
	assert.Equal(t, virtualAKCommonNamePrefix+f.ek.Subject.CommonName, cert.Subject.CommonName)
	assert.Equal(t, []string{vtpmTestTenant}, cert.Subject.OrganizationalUnit)
	assert.Empty(t, cert.Subject.Organization, "the caller's organization is in the subject")
	assert.Empty(t, cert.DNSNames, "the caller's DNS name is in the certificate")
}

func TestVirtualAKRequest_HasNoNameOfTheCaller(t *testing.T) {
	san := pkix.Extension{Id: oidSubjectAltNameExt, Value: []byte("caller")}
	other := pkix.Extension{Id: asn1.ObjectIdentifier{1, 2, 3}, Value: []byte("kept")}
	build := func() *CertificateRequest {
		return &CertificateRequest{
			TenantID:          "tenant-a",
			Subject:           Subject{CommonName: "caller", Organization: "Caller", Locality: "Caller"},
			SANS:              &SubjectAlternativeNames{DNS: []string{"caller.example.com"}},
			PermanentID:       "caller",
			SPIFFETrustDomain: "caller.example.com",
			SPIFFEName:        "caller",
			ExtraExtensions:   []pkix.Extension{san, other},
			CSRExtensions:     []pkix.Extension{other, san},
		}
	}
	request := build()
	got := virtualAKRequest(request, pkix.Name{CommonName: "ak-vm", OrganizationalUnit: []string{"tenant-a"}})
	assert.Equal(t, &CertificateRequest{
		TenantID:        "tenant-a",
		Subject:         Subject{CommonName: "ak-vm", OrganizationalUnit: "tenant-a"},
		ExtraExtensions: []pkix.Extension{other},
		CSRExtensions:   []pkix.Extension{other},
	}, got)
	assert.Equal(t, build(), request, "the caller's request was changed")
}

// A profile that writes the certificatePolicies extension itself replaces the
// policies of the template, so each is looked for in the signed certificate.
func TestAKActivation_CertificateWithoutARequiredPolicyNeverStored(t *testing.T) {
	virtual := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 29377, 101, 30}
	residency, restricted := OIDTCGVerifiedTPMResidency, OIDTCGVerifiedTPMRestricted
	own := func(oids ...asn1.ObjectIdentifier) func(ProfileProvider) ProfileProvider {
		return func(profile ProfileProvider) ProfileProvider {
			return ownPoliciesProfile{ProfileProvider: profile, policies: certificatePoliciesExt(t, oids...)}
		}
	}
	for name, tc := range map[string]struct {
		policies []asn1.ObjectIdentifier
		want     error
		detail   string
	}{
		"virtual":    {[]asn1.ObjectIdentifier{residency, restricted}, ErrVTPMAKVirtualPolicyMissing, ""},
		"residency":  {[]asn1.ObjectIdentifier{virtual, restricted}, ErrTCGMandatoryExtension, "tcg-cap-verifiedTPMResidency"},
		"restricted": {[]asn1.ObjectIdentifier{virtual, residency}, ErrTCGMandatoryExtension, "tcg-cap-verifiedTPMRestricted"},
		"none":       {[]asn1.ObjectIdentifier{virtual, residency, restricted}, nil, ""},
	} {
		t.Run("virtual TPM lacks "+name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			f.useAKProfile(t, own(tc.policies...))
			ch, err := f.beginAK()
			require.NoError(t, err)
			cert, err := f.completeAK(t, ch)
			if tc.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tc.want)
			assert.ErrorContains(t, err, tc.detail)
			assert.Nil(t, cert)
			f.noAKStored(t)
		})
	}
	for name, tc := range map[string]struct {
		policies []asn1.ObjectIdentifier
		detail   string
	}{
		"residency":  {[]asn1.ObjectIdentifier{restricted}, "tcg-cap-verifiedTPMResidency"},
		"restricted": {[]asn1.ObjectIdentifier{residency}, "tcg-cap-verifiedTPMRestricted"},
	} {
		t.Run("platform TPM lacks "+name, func(t *testing.T) {
			f := newAKActivationFixture(t)
			profile, err := f.ca.Profiles().Get(ProfileNameTCGAttestationKey)
			require.NoError(t, err)
			f.ca.profiles = &akProfileRegistry{ProfileRegistry: f.ca.Profiles(), profile: own(tc.policies...)(profile)}
			ch := f.begin(t)
			cert, err := f.ca.CompleteAKActivation(context.Background(), ch.ActivationID, f.lastSecret, f.request.TenantID)
			require.ErrorIs(t, err, ErrTCGMandatoryExtension)
			assert.ErrorContains(t, err, tc.detail)
			assert.Nil(t, cert)
			assertNoCertificatesStored(t, f.ca)
		})
	}
}

// An attempt of another tenant, with the right secret or a wrong one, does not
// end the owner's activation.
func TestCompleteAKActivation_OtherTenantLeavesTheChallenge(t *testing.T) {
	f := newAKActivationFixture(t)
	ch := f.begin(t)
	ctx := context.Background()
	for _, secret := range [][]byte{f.lastSecret, []byte("wrong")} {
		cert, err := f.ca.CompleteAKActivation(ctx, ch.ActivationID, secret, f.request.TenantID+"-other")
		require.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
		assert.Nil(t, cert)
	}
	cert, err := f.ca.CompleteAKActivation(ctx, ch.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)
	require.NotNil(t, cert)
	_, err = f.ca.CompleteAKActivation(ctx, ch.ActivationID, f.lastSecret, f.request.TenantID)
	require.ErrorIs(t, err, ErrTCGEnrollmentNotFound)
}
