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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"math/big"
	"slices"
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

func isVirtualEKKey(key string) bool { return strings.HasPrefix(key, virtualEKPrefix) }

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

// A platform AK carries the names of the request and the issuer it names.
func TestAKActivation_RequestFieldsChangedAfterBeginHaveNoEffect(t *testing.T) {
	complete := func(t *testing.T, change func(request *CertificateRequest)) (*x509.Certificate, *x509.Certificate) {
		t.Helper()
		f := newAKActivationFixture(t)
		f.request.SANS = &SubjectAlternativeNames{
			DNS:   []string{"ak.example.com"},
			IPs:   []string{"192.0.2.1"},
			Email: []string{"ak@example.com"},
			URIs:  []string{"https://ak.example.com/"},
		}
		issuer, err := x509.ParseCertificate(f.request.IssuerCert.Raw)
		require.NoError(t, err)
		ch := f.begin(t)
		change(f.request)
		cert, err := f.ca.CompleteAKActivation(context.Background(), ch.ActivationID, f.lastSecret, f.request.TenantID)
		require.NoError(t, err)
		return cert, issuer
	}

	t.Run("alternative names", func(t *testing.T) {
		cert, _ := complete(t, func(request *CertificateRequest) {
			request.SANS.DNS[0] = "other.example.com"
			request.SANS.IPs[0] = "192.0.2.2"
			request.SANS.Email[0] = "other@example.com"
			request.SANS.URIs[0] = "https://other.example.com/"
		})
		assert.Equal(t, []string{"ak.example.com"}, cert.DNSNames)
		require.Len(t, cert.IPAddresses, 1)
		assert.Equal(t, "192.0.2.1", cert.IPAddresses[0].String())
		assert.Equal(t, []string{"ak@example.com"}, cert.EmailAddresses)
		require.Len(t, cert.URIs, 1)
		assert.Equal(t, "https://ak.example.com/", cert.URIs[0].String())
	})
	t.Run("issuer certificate", func(t *testing.T) {
		cert, issuer := complete(t, func(request *CertificateRequest) {
			request.IssuerCert.RawSubject = nil
			request.IssuerCert.Subject = pkix.Name{CommonName: "another issuer"}
			request.IssuerCert.SubjectKeyId = []byte("another key id")
		})
		assert.Equal(t, issuer.RawSubject, cert.RawIssuer)
		assert.Equal(t, issuer.SubjectKeyId, cert.AuthorityKeyId)
	})
}

func TestSnapshotAKRequest_SharesNoField(t *testing.T) {
	build := func() *CertificateRequest {
		return &CertificateRequest{
			TenantID: vtpmTestTenant,
			SANS: &SubjectAlternativeNames{
				DNS: []string{"a"}, IPs: []string{"b"}, Email: []string{"c"}, URIs: []string{"d"},
				HardwareModuleName: &HardwareModuleInfo{HWType: asn1.ObjectIdentifier{1, 2, 3}, HWSerialNumber: "e"},
			},
			ExtKeyUsage:      []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			ExtraExtensions:  []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 4}, Value: []byte("f")}},
			CSRExtensions:    []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 5}, Value: []byte("g")}},
			TPMSpecification: &TCGTPMSpecification{Family: "2.0", Level: 0, Revision: 164},
		}
	}
	request := build()
	snapshot, err := snapshotAKRequest(request)
	require.NoError(t, err)
	require.Equal(t, build(), snapshot)

	request.TenantID = "x"
	for _, names := range [][]string{request.SANS.DNS, request.SANS.IPs, request.SANS.Email, request.SANS.URIs} {
		names[0] = "x"
	}
	request.SANS.HardwareModuleName.HWType[0] = 9
	request.SANS.HardwareModuleName.HWSerialNumber = "x"
	request.ExtKeyUsage[0] = x509.ExtKeyUsageAny
	for _, extension := range []pkix.Extension{request.ExtraExtensions[0], request.CSRExtensions[0]} {
		extension.Id[0] = 9
		extension.Value[0] = 'x'
	}
	request.ExtraExtensions[0].Critical = true
	request.CSRExtensions[0].Critical = true
	request.TPMSpecification.Revision = 1
	assert.Equal(t, build(), snapshot)
}

// The caller owns the buffer it parsed the issuer certificate from, and may
// use it again before completion.
func TestAKActivation_IssuerBufferReusedAfterBeginHasNoEffect(t *testing.T) {
	f := newAKActivationFixture(t)
	buffer := bytes.Clone(f.request.IssuerCert.Raw)
	want, err := x509.ParseCertificate(bytes.Clone(buffer))
	require.NoError(t, err)
	f.request.IssuerCert, err = x509.ParseCertificate(buffer)
	require.NoError(t, err)

	ch := f.begin(t)
	clear(buffer)
	cert, err := f.ca.CompleteAKActivation(context.Background(), ch.ActivationID, f.lastSecret, f.request.TenantID)
	require.NoError(t, err)
	assert.Equal(t, want.RawSubject, cert.RawIssuer)
	assert.Equal(t, want.SubjectKeyId, cert.AuthorityKeyId)
	require.NoError(t, cert.CheckSignatureFrom(want))
}

func TestAKActivation_IssuerCertificateWithoutEncodingRefused(t *testing.T) {
	f := newAKActivationFixture(t)
	f.request.IssuerCert.Raw = nil
	ch, err := f.ca.BeginAKActivation(context.Background(), f.request, f.akArea, f.ekCertDER)
	require.ErrorIs(t, err, ErrInvalidCertificate)
	assert.Nil(t, ch)
	assert.Empty(t, f.lastSecret, "a challenge was made")
}

// akProfileRegistry serves profile as the attestation key profile.
type akProfileRegistry struct {
	ProfileRegistry
	profile ProfileProvider
}

func (r *akProfileRegistry) Get(name string) (ProfileProvider, error) {
	if name == ProfileNameTCGAttestationKey {
		return r.profile, nil
	}
	return r.ProfileRegistry.Get(name)
}

// useAKProfile has the CA issue AK certificates under the profile wrap makes
// of the built-in one.
func (f *vtpmAKFixture) useAKProfile(t *testing.T, wrap func(ProfileProvider) ProfileProvider) {
	t.Helper()
	profile, err := f.ca.Profiles().Get(ProfileNameTCGAttestationKey)
	require.NoError(t, err)
	f.ca.profiles = &akProfileRegistry{ProfileRegistry: f.ca.Profiles(), profile: wrap(profile)}
}

// noAKStored requires that no certificate is stored under the virtual AK's
// name.
func (f *vtpmAKFixture) noAKStored(t *testing.T) {
	t.Helper()
	stored, err := f.ca.storedCertificate(virtualAKCommonNamePrefix + f.ek.Subject.CommonName)
	require.NoError(t, err)
	assert.Nil(t, stored)
}

// validatingProfile judges the finished template with validate.
type validatingProfile struct {
	ProfileProvider
	validate func(*x509.Certificate) error
}

func (p validatingProfile) ValidateTemplate(template *x509.Certificate) error {
	return p.validate(template)
}

func TestAKActivation_ProfileValidatesTheVirtualTemplate(t *testing.T) {
	for name, want := range map[string]error{"accepted": nil, "refused": errors.New("test: template refused")} {
		t.Run(name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			var seen []x509.OID
			f.useAKProfile(t, func(profile ProfileProvider) ProfileProvider {
				return validatingProfile{ProfileProvider: profile, validate: func(template *x509.Certificate) error {
					seen = template.Policies
					return want
				}}
			})
			ch, err := f.beginAK()
			require.NoError(t, err)
			cert, err := f.completeAK(t, ch)

			assert.True(t, slices.ContainsFunc(seen, evidence.OIDVirtualTPMPolicy.Equal), "the profile did not see the virtual TPM policy")
			if want == nil {
				require.NoError(t, err)
				assert.True(t, evidence.HasVirtualTPMPolicy(cert))
				return
			}
			require.ErrorIs(t, err, want)
			require.ErrorIs(t, err, ErrInvalidProfile)
			assert.Nil(t, cert)
			f.noAKStored(t)
		})
	}
}

// ownPoliciesProfile writes the certificatePolicies extension itself, which
// crypto/x509 then encodes instead of the template's Policies.
type ownPoliciesProfile struct {
	ProfileProvider
	policies pkix.Extension
}

func (p ownPoliciesProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.ProfileProvider.Apply(template, request); err != nil {
		return err
	}
	template.ExtraExtensions = append(template.ExtraExtensions, p.policies)
	return nil
}

func TestAKActivation_CertificateWithoutVirtualPolicyNeverStored(t *testing.T) {
	f := newVTPMAKFixture(t)
	f.useAKProfile(t, func(profile ProfileProvider) ProfileProvider {
		return ownPoliciesProfile{
			ProfileProvider: profile,
			policies:        certificatePoliciesExt(t, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 7}),
		}
	})
	ch, err := f.beginAK()
	require.NoError(t, err)

	cert, err := f.completeAK(t, ch)
	require.ErrorIs(t, err, ErrVTPMAKVirtualPolicyMissing)
	assert.Nil(t, cert)
	f.noAKStored(t)
}

// The other issuer is even a configured manufacturer anchor: a virtual EK is
// this CA's own or none.
func TestAKActivation_VirtualEKOfAnotherIssuerRefused(t *testing.T) {
	f := newVTPMAKFixture(t)
	other := newVTPMAKFixture(t)
	f.ca.config.TCGConfig = trustAnchorsFile(t, other.interCert)
	f.ek = other.ek
	// Both records are made here, so only the issuer can refuse it.
	require.NoError(t, f.ca.recordCertTenant(context.Background(), f.ek.SerialNumber, vtpmTestTenant))
	require.NoError(t, f.ca.recordVirtualEK(context.Background(), f.ek, vtpmTestTenant))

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

// An EK certificate the endorsement intermediate signed outside the vTPM EK
// issuer names a virtual TPM and a tenant, but no host was verified for it.
func TestAKActivation_VirtualEKWithoutVerifiedHostRefused(t *testing.T) {
	ctx := context.Background()
	for name, record := range map[string]func(t *testing.T, f *vtpmAKFixture, issued *x509.Certificate){
		"no record": func(*testing.T, *vtpmAKFixture, *x509.Certificate) {},
		"record of the issuer's certificate under the serial": func(t *testing.T, f *vtpmAKFixture, issued *x509.Certificate) {
			data, err := f.ca.revocationStore.Get(ctx, virtualEKStorageKey(issued.SerialNumber))
			require.NoError(t, err)
			require.NoError(t, f.ca.revocationStore.Put(ctx, virtualEKStorageKey(f.ek.SerialNumber), data))
		},
		"record of another certificate with the serial": func(t *testing.T, f *vtpmAKFixture, issued *x509.Certificate) {
			other := *issued
			other.SerialNumber = f.ek.SerialNumber
			require.NoError(t, f.ca.recordVirtualEK(ctx, &other, vtpmTestTenant))
		},
		"record for another tenant": func(t *testing.T, f *vtpmAKFixture, _ *x509.Certificate) {
			require.NoError(t, f.ca.recordVirtualEK(ctx, f.ek, "tenant-b"))
		},
		"malformed record": func(t *testing.T, f *vtpmAKFixture, _ *x509.Certificate) {
			require.NoError(t, f.ca.revocationStore.Put(ctx, virtualEKStorageKey(f.ek.SerialNumber), []byte("{")))
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newVTPMAKFixture(t)
			issued := f.ek
			f.ek = f.signVirtualEK(t, issued.Subject.CommonName)
			require.NoError(t, f.ca.recordCertTenant(ctx, f.ek.SerialNumber, vtpmTestTenant))
			record(t, f, issued)
			f.refusedAtBegin(t, ErrTCGEKCertUntrusted)

			// The same certificate passes once the issuer's record is there.
			require.NoError(t, f.ca.recordVirtualEK(ctx, f.ek, vtpmTestTenant))
			_, err := f.beginAK()
			require.NoError(t, err)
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

// certTenantSerials returns the serials the CA has a tenant record of.
func certTenantSerials(t *testing.T, ca *CA) []string {
	t.Helper()
	var serials []string
	require.NoError(t, ca.revocationStore.Scan(context.Background(), certTenantPrefix, func(key string, _ []byte) error {
		serials = append(serials, strings.TrimSuffix(strings.TrimPrefix(key, certTenantPrefix), ".json"))
		return nil
	}))
	return serials
}

// recordingSerials keeps every serial number it hands out.
type recordingSerials struct {
	SerialGenerator
	issued []*big.Int
}

func (r *recordingSerials) Generate(ctx context.Context) (*big.Int, error) {
	serial, err := r.SerialGenerator.Generate(ctx)
	if err == nil {
		r.issued = append(r.issued, serial)
	}
	return serial, err
}

// A certificate refused for its name is nobody's: its serial has no owner.
func TestAKActivation_RefusedNameLeavesNoOwnerRecord(t *testing.T) {
	ctx := context.Background()
	f := newVTPMAKFixture(t)
	_, err := f.ca.issueAKCertificate(ctx, &CertificateRequest{
		TenantID: "tenant-b", Subject: Subject{CommonName: virtualAKCommonNamePrefix + f.ek.Subject.CommonName},
	}, generateTestECDSAKey(t).Public())
	require.NoError(t, err)
	before := certTenantSerials(t, f.ca)
	serials := &recordingSerials{SerialGenerator: f.ca.serialGen}
	f.ca.serialGen = serials

	for attempt := 1; attempt <= 2; attempt++ {
		ch, err := f.beginAK()
		require.NoError(t, err)
		_, err = f.completeAK(t, ch)
		require.ErrorIs(t, err, ErrCertificateAlreadyExists)
		require.Len(t, serials.issued, attempt)
		for _, serial := range serials.issued {
			owner, err := f.ca.CertificateTenant(ctx, serial)
			require.NoError(t, err)
			assert.Empty(t, owner, "attempt %d: the refused serial has an owner", attempt)
		}
		assert.ElementsMatch(t, before, certTenantSerials(t, f.ca))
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
		"tenant":        isCertTenantKey,
		"verified host": isVirtualEKKey,
		"revocation":    func(key string) bool { return !isCertTenantKey(key) && !isVirtualEKKey(key) },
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
	require.NoError(t, f.ca.recordVirtualEK(context.Background(), f.ek, vtpmTestTenant))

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
	require.ErrorIs(t, requireAKPolicies(cert, true), ErrVTPMAKVirtualPolicyMissing)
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

	virtual := f.issueAK(t)
	cert, err := issueLAK(virtual)
	require.ErrorIs(t, err, ErrTCGIAKUntrusted)
	assert.Nil(t, cert)

	// The signed encoding decides, whatever the decoded fields say.
	changed := *virtual
	changed.Policies, changed.PolicyIdentifiers = nil, nil
	cert, err = issueLAK(&changed)
	require.ErrorIs(t, err, ErrTCGIAKUntrusted)
	assert.Nil(t, cert)

	unencoded := *platform
	unencoded.Raw = nil
	cert, err = issueLAK(&unencoded)
	require.ErrorIs(t, err, ErrTCGIAKUntrusted)
	assert.Nil(t, cert)
}
