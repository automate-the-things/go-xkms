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
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// vtpmAKFixture is a virtual TPM whose EK certificate its CA issued, with an
// attestation key to certify.
type vtpmAKFixture struct {
	*vtpmFixture
	ek      *x509.Certificate
	akKey   *ecdsa.PrivateKey
	akArea  []byte
	request *CertificateRequest
}

func newVTPMAKFixture(t *testing.T) *vtpmAKFixture {
	t.Helper()
	f := &vtpmAKFixture{vtpmFixture: newVTPMFixture(t, generateTestECDSAKey(t))}
	f.ek = f.issueEK(t)
	f.akKey = generateTestECDSAKey(t)
	f.akArea = lakFixturePublicArea(t, &f.akKey.PublicKey)
	f.request = &CertificateRequest{
		TenantID: vtpmTestTenant,
		Subject:  Subject{CommonName: "caller-chosen", Organization: "Caller"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"caller.example.com"}},
	}
	return f
}

// issueEK issues the virtual EK certificate of the fixture's request.
func (f *vtpmAKFixture) issueEK(t *testing.T) *x509.Certificate {
	t.Helper()
	ctx := context.Background()
	ch, err := f.issuer.Begin(ctx, f.req)
	require.NoError(t, err)
	cert, err := f.issuer.Complete(ctx, ch.ChallengeID, f.activate(t, ch), f.activateHost(t, ch), vtpmTestTenant)
	require.NoError(t, err)
	return cert
}

func (f *vtpmAKFixture) beginAK() (*TCGAKActivationChallenge, error) {
	return f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, f.ek.Raw)
}

// completeAK answers ch as the virtual TPM would.
func (f *vtpmAKFixture) completeAK(t *testing.T, ch *TCGAKActivationChallenge) (*x509.Certificate, error) {
	t.Helper()
	name, err := tpm2.ActivationKeyName(f.akArea)
	require.NoError(t, err)
	secret := softwareActivateCredential(t, f.ekKey, name, ch.CredentialBlob, ch.EncryptedSecret)
	return f.ca.CompleteAKActivation(context.Background(), ch.ActivationID, secret, vtpmTestTenant)
}

// issueAK runs the whole activation.
func (f *vtpmAKFixture) issueAK(t *testing.T) *x509.Certificate {
	t.Helper()
	ch, err := f.beginAK()
	require.NoError(t, err)
	cert, err := f.completeAK(t, ch)
	require.NoError(t, err)
	return cert
}

// refusedAtBegin requires the activation to be refused with want before a
// challenge is made.
func (f *vtpmAKFixture) refusedAtBegin(t *testing.T, want error) {
	t.Helper()
	ch, err := f.beginAK()
	require.ErrorIs(t, err, want)
	assert.Nil(t, ch, "a refused activation returned a challenge")
}

// signVirtualEK signs a virtual EK certificate named cn with the CA's own
// endorsement intermediate, past the issuer that would refuse the name.
func (f *vtpmAKFixture) signVirtualEK(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyAgreement,
		BasicConstraintsValid: true,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{OIDTCGKpEKCertificate},
		Policies:              []x509.OID{evidence.OIDVirtualTPMPolicy},
	}, f.interCert, f.ekKey.Public(), f.interKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// unreadableStore fails the reads of the keys match reports.
type unreadableStore struct {
	storage.Backend
	match func(key string) bool
}

var errUnreadable = errors.New("test: storage unreadable")

func (s *unreadableStore) Get(ctx context.Context, key string) ([]byte, error) {
	if s.match(key) {
		return nil, errUnreadable
	}
	return s.Backend.Get(ctx, key)
}

func isCertTenantKey(key string) bool { return strings.HasPrefix(key, certTenantPrefix) }

func TestAKActivation_VirtualEKGivesAVirtualAK(t *testing.T) {
	f := newVTPMAKFixture(t)
	cert := f.issueAK(t)

	assert.True(t, evidence.HasVirtualTPMPolicy(cert), "the AK certificate of a virtual TPM lacks the virtual TPM policy")
	assertAKResidencyPolicies(t, cert)
	assert.True(t, f.akKey.PublicKey.Equal(cert.PublicKey), "the certified key is not the activated AK")

	want, err := EKCertificatePermanentIdentifier(f.ek)
	require.NoError(t, err)
	got, assigner := akPermanentIdentifier(t, cert)
	assert.Equal(t, want, got)
	assert.True(t, assigner.Equal(OIDTCGOnEKPermIdSha256))

	owner, err := f.ca.CertificateTenant(context.Background(), cert.SerialNumber)
	require.NoError(t, err)
	assert.Equal(t, vtpmTestTenant, owner)

	// The shared profile is not changed: a later platform AK stays clean.
	platform, err := f.ca.issueAKCertificate(context.Background(), &CertificateRequest{
		TenantID: vtpmTestTenant, Subject: Subject{CommonName: "platform"},
	}, generateTestECDSAKey(t).Public())
	require.NoError(t, err)
	assert.False(t, evidence.HasVirtualTPMPolicy(platform))
}

func TestAKActivation_VirtualAKSubjectIsTheCAs(t *testing.T) {
	f := newVTPMAKFixture(t)
	cert := f.issueAK(t)

	assert.Equal(t, "ak-"+f.ek.Subject.CommonName, cert.Subject.CommonName)
	assert.Empty(t, cert.Subject.Organization, "the caller's organization is in the subject")
	assert.Empty(t, cert.DNSNames, "the caller's DNS name is in the certificate")
}

// The certificate is of the request BeginAKActivation judged, whatever the
// caller does to its request afterwards.
func TestAKActivation_RequestChangedAfterBeginHasNoEffect(t *testing.T) {
	f := newVTPMAKFixture(t)
	ch, err := f.beginAK()
	require.NoError(t, err)
	f.request.TenantID = "tenant-b"

	cert, err := f.completeAK(t, ch)
	require.NoError(t, err)
	owner, err := f.ca.CertificateTenant(context.Background(), cert.SerialNumber)
	require.NoError(t, err)
	assert.Equal(t, vtpmTestTenant, owner)
}

// The other issuer is even a configured manufacturer anchor: a virtual EK is
// this CA's own or none.
func TestAKActivation_VirtualEKOfAnotherIssuerRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	other := newVTPMAKFixture(t)
	f.ca.config.TCGConfig = trustAnchorsFile(t, other.interCert)
	f.ek = other.ek
	// The tenant is recorded here, so only the issuer can refuse it.
	require.NoError(t, f.ca.recordCertTenant(context.Background(), f.ek.SerialNumber, vtpmTestTenant))

	f.refusedAtBegin(t, ErrTCGEKCertUntrusted)
}

func TestAKActivation_VirtualEKOfAnotherTenantRefused(t *testing.T) {
	for _, tenant := range []string{"tenant-b", ""} {
		t.Run("request of "+tenant, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			f.request.TenantID = tenant
			ch, err := f.beginAK()
			require.ErrorIs(t, err, ErrTCGEKCertUntrusted)
			assert.Nil(t, ch)
			assert.NotContains(t, err.Error(), vtpmTestTenant, "the refusal names the owning tenant")
		})
	}
}

// The EK certificate is the CA's own and unchanged; only its record differs.
func TestAKActivation_VirtualEKWithoutMatchingRecordRefused(t *testing.T) {
	ctx := context.Background()
	for name, tc := range map[string]struct {
		tenant string
		record func(t *testing.T, f *vtpmAKFixture)
	}{
		"no record": {vtpmTestTenant, func(t *testing.T, f *vtpmAKFixture) {
			require.NoError(t, f.ca.deleteCertTenant(ctx, f.ek.SerialNumber))
		}},
		"no record and no tenant": {"", func(t *testing.T, f *vtpmAKFixture) {
			require.NoError(t, f.ca.deleteCertTenant(ctx, f.ek.SerialNumber))
		}},
		"record and request without tenant": {"", func(t *testing.T, f *vtpmAKFixture) {
			require.NoError(t, f.ca.recordCertTenant(ctx, f.ek.SerialNumber, ""))
		}},
		"record of another serial": {vtpmTestTenant, func(t *testing.T, f *vtpmAKFixture) {
			require.NoError(t, f.ca.revocationStore.Put(ctx, certTenantStorageKey(f.ek.SerialNumber),
				[]byte(`{"serial":"1","tenant_id":"`+vtpmTestTenant+`"}`)))
		}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			tc.record(t, f)
			f.request.TenantID = tc.tenant
			f.refusedAtBegin(t, ErrTCGEKCertUntrusted)
		})
	}
}

// The subject of a virtual AK follows from the EK's, so two tenants can come
// to the same certificate store name.
func TestAKActivation_CertificateOfAnotherTenantKept(t *testing.T) {
	ctx := context.Background()
	for name, recorded := range map[string]bool{"tenant recorded": true, "tenant in the subject only": false} {
		t.Run(name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			cn := virtualAKCommonNamePrefix + f.ek.Subject.CommonName
			theirs, err := f.ca.issueAKCertificate(ctx, &CertificateRequest{
				TenantID: "tenant-b", Subject: Subject{CommonName: cn},
			}, generateTestECDSAKey(t).Public())
			require.NoError(t, err)
			if !recorded {
				require.NoError(t, f.ca.deleteCertTenant(ctx, theirs.SerialNumber))
			}

			ch, err := f.beginAK()
			require.NoError(t, err)
			cert, err := f.completeAK(t, ch)
			require.ErrorIs(t, err, ErrCertificateAlreadyExists)
			assert.Nil(t, cert)
			assert.NotContains(t, err.Error(), "tenant-b", "the refusal names the owning tenant")

			stored, err := f.ca.storedCertificate(cn)
			require.NoError(t, err)
			require.NotNil(t, stored)
			assert.Equal(t, theirs.Raw, stored.Raw, "the other tenant's certificate was replaced")
		})
	}
}

func TestAKActivation_SameTenantReplacesItsCertificate(t *testing.T) {
	for name, recorded := range map[string]bool{"tenant recorded": true, "tenant in the subject only": false} {
		t.Run(name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			first := f.issueAK(t)
			if !recorded {
				require.NoError(t, f.ca.deleteCertTenant(context.Background(), first.SerialNumber))
			}
			second := f.issueAK(t)
			require.NotEqual(t, first.SerialNumber, second.SerialNumber)

			stored, err := f.ca.storedCertificate(second.Subject.CommonName)
			require.NoError(t, err)
			require.NotNil(t, stored)
			assert.Equal(t, second.Raw, stored.Raw)
		})
	}
}

// An owner that cannot be read is not taken for the request's tenant.
func TestAKActivation_StoredCertificateWithUnreadableOwnerKept(t *testing.T) {
	f := newVTPMAKFixture(t)
	first := f.issueAK(t)
	ch, err := f.beginAK()
	require.NoError(t, err)
	key := certTenantStorageKey(first.SerialNumber)
	f.ca.revocationStore = &unreadableStore{Backend: f.ca.revocationStore, match: func(k string) bool { return k == key }}

	cert, err := f.completeAK(t, ch)
	require.ErrorIs(t, err, ErrStorageError)
	assert.Nil(t, cert)
	stored, err := f.ca.storedCertificate(first.Subject.CommonName)
	require.NoError(t, err)
	require.NotNil(t, stored)
	assert.Equal(t, first.Raw, stored.Raw)
}

func TestAKActivation_RevokedVirtualEKRefused(t *testing.T) {
	t.Run("before the activation", func(t *testing.T) {
		f := newVTPMAKFixture(t)
		require.NoError(t, f.ca.Revoke(context.Background(), f.ek.SerialNumber, 1))
		f.refusedAtBegin(t, ErrCertificateRevoked)
	})
	t.Run("between challenge and completion", func(t *testing.T) {
		f := newVTPMAKFixture(t)
		ch, err := f.beginAK()
		require.NoError(t, err)
		require.NoError(t, f.ca.Revoke(context.Background(), f.ek.SerialNumber, 1))

		cert, err := f.completeAK(t, ch)
		require.ErrorIs(t, err, ErrCertificateRevoked)
		assert.Nil(t, cert)
	})
}

// A record that cannot be read refuses the virtual EK; it is never taken
// for "not revoked" or "no tenant".
func TestAKActivation_VirtualEKWithUnreadableRecordRefused(t *testing.T) {
	for name, match := range map[string]func(string) bool{
		"tenant":     isCertTenantKey,
		"revocation": func(key string) bool { return !isCertTenantKey(key) },
	} {
		t.Run(name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			f.ca.revocationStore = &unreadableStore{Backend: f.ca.revocationStore, match: match}
			f.refusedAtBegin(t, ErrTCGEKCertUntrusted)
			_, err := f.beginAK()
			require.ErrorIs(t, err, errUnreadable)
		})
	}
}

func TestAKActivation_VirtualEKSubjectMalformedRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	f.ek = f.signVirtualEK(t, "vm-17")
	// Recorded for the request's tenant: only the subject is wrong.
	require.NoError(t, f.ca.recordCertTenant(context.Background(), f.ek.SerialNumber, vtpmTestTenant))

	f.refusedAtBegin(t, evidence.ErrVirtualTPMSubject)
	f.refusedAtBegin(t, ErrTCGEKCertUntrusted)
}

func TestAKActivation_VirtualEKWithoutEndorsementIntermediateRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	f.ca.endorsementCert = nil
	f.refusedAtBegin(t, ErrTCGEKCertUntrusted)
	f.refusedAtBegin(t, ErrEndorsementIssuerNotConfigured)
}

func TestVerifyVirtualEKCertificate_PlatformEKRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	err := f.ca.verifyVirtualEKCertificate(context.Background(), issueDefaultEK(t, f.ca), vtpmTestTenant)
	require.ErrorIs(t, err, ErrTCGEKCertUntrusted)
	assert.Contains(t, err.Error(), "no virtual TPM policy")
}

func TestCheckVirtualEKNotRevoked_NoSerialRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	require.ErrorIs(t, f.ca.checkVirtualEKNotRevoked(context.Background(), nil), ErrTCGEKCertUntrusted)
}

func TestAKActivation_PlatformAKHasNoVirtualPolicy(t *testing.T) {
	f := newAKActivationFixture(t)
	ch := f.begin(t)
	cert, err := f.ca.CompleteAKActivation(context.Background(), ch.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)

	assert.False(t, evidence.HasVirtualTPMPolicy(cert), "a platform TPM's AK certificate carries the virtual TPM policy")
	assertAKResidencyPolicies(t, cert)
	assert.Equal(t, f.request.Subject.CommonName, cert.Subject.CommonName)
	// The check before storage refuses such a certificate for a virtual TPM.
	require.ErrorIs(t, requireVirtualAKPolicy(cert), ErrVTPMAKVirtualPolicyMissing)
}

// The endorsement intermediate is a configured anchor, so only the virtual
// policy keeps a virtual TPM from enrolling as a platform's.
func TestEnrollDevice_VirtualEKRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	f.ca.config.TCGConfig = trustAnchorsFile(t, f.interCert)
	fake := &fakeActivationTPM{}
	previous := tpmInstance.Load()
	f.ca.SetTPM(fake)
	t.Cleanup(func() { tpmInstance.Store(previous) })

	enroll := func(ek *x509.Certificate) (*TCGEnrollmentChallenge, error) {
		device := buildSoftwareTCGCSRWithEKCert(t, softwareCSRModel, "SN-VTPM", ek.Raw)
		packed, err := tpm2.PackIDevIDCSR(device.csr)
		require.NoError(t, err)
		return f.ca.EnrollDevice(context.Background(), packed, f.request)
	}
	_, err := enroll(issueDefaultEK(t, f.ca))
	require.NoError(t, err, "a platform EK of the same intermediate")

	challenge, err := enroll(f.ek)
	require.ErrorIs(t, err, ErrTCGEKCertUntrusted)
	assert.Nil(t, challenge)
}

func TestIssueLAKCertificate_VirtualIAKRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	lakKey := generateTestECDSAKey(t)
	lakArea := lakFixturePublicArea(t, &lakKey.PublicKey)
	nonce := []byte("nonce-virtual-iak")
	certifyInfo, sig := buildLAKCertifyEvidence(t, f.akKey, lakArea, nonce)

	issueLAK := func(iak *x509.Certificate) (*x509.Certificate, error) {
		return f.ca.IssueLAKCertificate(context.Background(), &CertificateRequest{
			TenantID:           vtpmTestTenant,
			TPMManufacturer:    "id:49465800",
			TPMModel:           "NPCT6xx",
			TPMFirmwareVersion: "7.2.3.1",
		}, &LAKCertificationEvidence{
			CertifyInfo:        certifyInfo,
			Signature:          sig,
			SignatureAlgorithm: x509.ECDSAWithSHA256,
			IAKCertificate:     iak,
			LAKPublicArea:      lakArea,
			Nonce:              nonce,
		})
	}
	// The same key with a platform AK certificate certifies the LAK.
	platform, err := f.ca.issueAKCertificate(context.Background(), &CertificateRequest{
		TenantID: vtpmTestTenant, Subject: Subject{CommonName: "platform"},
	}, f.akKey.Public())
	require.NoError(t, err)
	_, err = issueLAK(platform)
	require.NoError(t, err)

	cert, err := issueLAK(f.issueAK(t))
	require.ErrorIs(t, err, ErrTCGIAKUntrusted)
	assert.Nil(t, cert)
}
