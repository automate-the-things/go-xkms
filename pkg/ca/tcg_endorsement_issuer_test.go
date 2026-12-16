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
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testEndorsementCN is the common name withTestEndorsementIdentity gives the
// TPM endorsement intermediate.
const testEndorsementCN = "Test TPM Endorsement CA"

// withTestEndorsementIdentity adds a TPM endorsement intermediate below the
// root of cfg, carrying the root's revocation and AIA endpoints. The issuing
// CA is unchanged.
func withTestEndorsementIdentity(cfg *MultiIdentityCAConfig) {
	root := cfg.Identity[0]
	keys := DefaultKeyConfig()
	keys[0].KeyType = "CA"
	cfg.Identity = append(cfg.Identity, Identity{
		Subject: Subject{
			CommonName:   testEndorsementCN,
			Organization: root.Subject.Organization,
			Country:      "US",
		},
		Valid:                  DefaultIntermediateValidityYears,
		Keys:                   keys,
		ParentCA:               root.Subject.CommonName,
		Purpose:                IdentityPurposeTPMEndorsement,
		MaxPathLengthZero:      true,
		OCSPServers:            root.OCSPServers,
		CRLDistributionPoints:  root.CRLDistributionPoints,
		IssuingCertificateURLs: root.IssuingCertificateURLs,
	})
}

// defaultEndorsementTestConfig is DefaultMultiIdentityCAConfigWithIntermediate
// with test key types: root, TLS intermediate (issuing) and the TPM
// endorsement intermediate.
func defaultEndorsementTestConfig() *MultiIdentityCAConfig {
	// The unmodified default: its keys leave key-type unset, so Init must
	// resolve every CA signer with the KeyTypeCA default.
	return DefaultMultiIdentityCAConfigWithIntermediate()
}

// issueDefaultEK issues an EK certificate from testCA's own issuers.
func issueDefaultEK(t *testing.T, testCA *CA) *x509.Certificate {
	t.Helper()
	ek, err := testCA.IssueEKCertificate(context.Background(), &CertificateRequest{
		TenantID:        testTenant,
		Subject:         Subject{CommonName: "ek-default"},
		TPMManufacturer: softwareCSRManufacturer,
	}, generateTestECDSAKey(t).Public())
	require.NoError(t, err)
	return ek
}

// endorsementIssuer returns an Issuer over testCA's endorsement intermediate.
func endorsementIssuer(t *testing.T, testCA *CA) *Issuer {
	t.Helper()
	identity := testCA.config.EndorsementIdentity()
	require.NotNil(t, identity)
	signer, cert, err := testCA.IssuerForIdentity(context.Background(), identity.Subject.CommonName)
	require.NoError(t, err)
	return &Issuer{Signer: signer, Certificate: cert, Identity: identity}
}

func TestDefaultConfig_CreatesEndorsementIntermediateUnderRoot(t *testing.T) {
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())

	endorsement, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)
	assert.Equal(t, "TPM Endorsement CA", endorsement.Subject.CommonName)
	assert.True(t, endorsement.IsCA)
	assert.Equal(t, 0, endorsement.MaxPathLen)
	assert.True(t, endorsement.MaxPathLenZero, "pathLenConstraint 0")
	assert.True(t, hasEKUOID(endorsement, OIDTCGKpEKCertificate), "EKU tcg-kp-EKCertificate (EK Credential Profile v2.6 §3.2.16)")

	// A sibling of the TLS intermediate under the root, not its child; the
	// TLS intermediate stays the issuing CA.
	require.NoError(t, endorsement.CheckSignatureFrom(testCA.rootCert))
	require.NotNil(t, testCA.intermediateCert)
	assert.Equal(t, "Intermediate CA", testCA.intermediateCert.Subject.CommonName)
	assert.Error(t, endorsement.CheckSignatureFrom(testCA.intermediateCert))
}

// caOverStores builds an uninitialized CA over existing key and certificate
// stores, as a restart does.
func caOverStores(cfg *MultiIdentityCAConfig, backend xkms.Backend, cs certstore.CertStore) *CA {
	return &CA{
		config:          cfg,
		keyStore:        backend,
		keystoreMap:     map[types.StoreType]xkms.Backend{types.StoreSoftware: backend},
		certStore:       cs,
		revocationStore: storage.NewMemory(),
		revocations:     make(map[string]*RevocationInfo),
		serialGen:       NewSerialGenerator(NewMemoryStorage()),
		profiles:        NewDefaultProfileRegistry(),
	}
}

func TestEndorsementIssuerCertificate_NotReplacedThroughTheCertStore(t *testing.T) {
	testCA, backend, cs := newClusterTestCA(t, defaultEndorsementTestConfig())
	original, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)

	// A CA certificate carrying the EK OID under the same common name, for
	// another key, replaces the store's record.
	otherKey := generateTestECDSAKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               original.Subject,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		UnknownExtKeyUsage:    tcgEKCertificateExtKeyUsage(),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, otherKey.Public(), otherKey)
	require.NoError(t, err)
	replacement, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	require.NoError(t, cs.StoreCertificate(replacement))
	stored, err := cs.GetCertificate(original.Subject.CommonName)
	require.NoError(t, err)
	require.Equal(t, replacement.Raw, stored.Raw, "the store's record was replaced")

	// The running CA still returns, and signs EKs under, the original.
	got, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)
	assert.Equal(t, original.Raw, got.Raw)
	ek := issueDefaultEK(t, testCA)
	require.NoError(t, ek.CheckSignatureFrom(original))

	// A restart refuses the replacement instead of trusting it.
	err = caOverStores(defaultEndorsementTestConfig(), backend, cs).Load(context.Background())
	require.ErrorIs(t, err, ErrEndorsementIssuerInvalid)
}

func TestLoad_ProvisionsOnlyTheMissingEndorsementIntermediate(t *testing.T) {
	// A deployment that predates the intermediate: root plus TLS
	// intermediate only.
	cfg := DefaultMultiIdentityCAConfigWithIntermediate()
	cfg.Identity = cfg.Identity[:2]
	_, backend, cs := newClusterTestCA(t, cfg)
	rootBefore, err := cs.GetCertificate("Root CA")
	require.NoError(t, err)
	tlsBefore, err := cs.GetCertificate("Intermediate CA")
	require.NoError(t, err)

	restarted := caOverStores(defaultEndorsementTestConfig(), backend, cs)
	require.NoError(t, restarted.Load(context.Background()))

	rootAfter, err := cs.GetCertificate("Root CA")
	require.NoError(t, err)
	tlsAfter, err := cs.GetCertificate("Intermediate CA")
	require.NoError(t, err)
	assert.Equal(t, rootBefore.Raw, rootAfter.Raw, "root not reissued")
	assert.Equal(t, tlsBefore.Raw, tlsAfter.Raw, "TLS intermediate not reissued")

	endorsement, err := restarted.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.NoError(t, endorsement.CheckSignatureFrom(rootBefore))
	ek := issueDefaultEK(t, restarted)
	require.NoError(t, ek.CheckSignatureFrom(endorsement))
}

func TestIssueEKCertificate_DefaultConfigChainsToEndorsementIntermediate(t *testing.T) {
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	endorsement, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)

	ek := issueDefaultEK(t, testCA)

	require.NoError(t, ek.CheckSignatureFrom(endorsement))
	assert.Equal(t, endorsement.Subject.CommonName, ek.Issuer.CommonName)
	assert.Equal(t, endorsement.SubjectKeyId, ek.AuthorityKeyId)
	assert.Error(t, ek.CheckSignatureFrom(testCA.intermediateCert), "an EK must never chain to the TLS issuer")
}

func TestIssueEKCertificate_WithoutEndorsementIntermediateRefused(t *testing.T) {
	// A root-only CA: the root is the TLS issuer, so no EK may be signed.
	testCA := setupTestCA(t)
	_, err := testCA.IssueEKCertificate(context.Background(), &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "ek-refused"},
	}, generateTestECDSAKey(t).Public())
	require.ErrorIs(t, err, ErrEndorsementIssuerNotConfigured)

	_, err = testCA.EndorsementIssuerCertificate()
	require.ErrorIs(t, err, ErrEndorsementIssuerNotConfigured)
}

func TestEndorsementIntermediate_RefusesEveryNonEKProfile(t *testing.T) {
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	issuer := endorsementIssuer(t, testCA)

	spec := func(t *testing.T, profileName string) *CertificateSpec {
		t.Helper()
		profile, err := testCA.profiles.Get(profileName)
		require.NoError(t, err)
		var dnsNames []string
		if profileName == "server" || profileName == "client" {
			dnsNames = []string{"leaf.example.com"}
		}
		return &CertificateSpec{
			Serial:    big.NewInt(time.Now().UnixNano()),
			Subject:   pkix.Name{CommonName: "leaf-" + profileName, OrganizationalUnit: []string{testTenant}},
			NotBefore: time.Now().Add(-time.Minute),
			NotAfter:  time.Now().Add(time.Hour),
			PublicKey: generateTestECDSAKey(t).Public(),
			Profile:   profile,
			DNSNames:  dnsNames,
			Request: &CertificateRequest{
				TenantID:   testTenant,
				Subject:    Subject{CommonName: "leaf-" + profileName},
				ProdModel:  softwareCSRModel,
				ProdSerial: softwareCSRSerial,
			},
		}
	}

	for _, name := range []string{
		"server", "client", ProfileNameCodeSigning, ProfileNameCA,
		ProfileNameTCGAttestationKey, ProfileNameTCGInitialAK, ProfileNameTCGDeviceIdentity,
	} {
		t.Run(name, func(t *testing.T) {
			cert, err := issuer.Issue(rand.Reader, spec(t, name))
			require.ErrorIs(t, err, ErrEndorsementIssuerEKOnly)
			assert.Nil(t, cert)
		})
	}

	t.Run(ProfileNameTCGEndorsementKey, func(t *testing.T) {
		cert, err := issuer.Issue(rand.Reader, spec(t, ProfileNameTCGEndorsementKey))
		require.NoError(t, err)
		require.NoError(t, cert.CheckSignatureFrom(issuer.Certificate))
		// The DER carries the EK profile's constraints and usages.
		parsed, err := x509.ParseCertificate(cert.Raw)
		require.NoError(t, err)
		assert.False(t, parsed.IsCA)
		assert.Zero(t, parsed.KeyUsage&x509.KeyUsageCertSign)
		assert.True(t, hasEKUOID(parsed, OIDTCGKpEKCertificate))
	})

	// A caller-supplied extension that would replace the profile's
	// basicConstraints, keyUsage or extKeyUsage on the wire is refused.
	caBC, err := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	require.NoError(t, err)
	serverEKU, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
	require.NoError(t, err)
	certSignKU, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x04}, BitLength: 6})
	require.NoError(t, err)
	for name, ext := range map[string]pkix.Extension{
		"basicConstraints CA": {Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: caBC},
		"keyUsage certSign":   {Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: certSignKU},
		"extKeyUsage server":  {Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: serverEKU},
	} {
		t.Run("override "+name, func(t *testing.T) {
			ekSpec := spec(t, ProfileNameTCGEndorsementKey)
			ekSpec.ExtraExtensions = []pkix.Extension{ext}
			cert, err := issuer.Issue(rand.Reader, ekSpec)
			require.ErrorIs(t, err, ErrEndorsementIssuerEKOnly)
			assert.Nil(t, cert)
		})
	}
}

func TestEndorsementIntermediate_TenantSignerIsRefusedForAK(t *testing.T) {
	// A caller handing the endorsement intermediate's key to an AK path is
	// refused at signing, whichever path built the template.
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	issuer := endorsementIssuer(t, testCA)

	request := &CertificateRequest{
		TenantID:   testTenant,
		Subject:    Subject{CommonName: "ak-refused"},
		Signer:     issuer.Signer,
		IssuerCert: issuer.Certificate,
	}
	// resolveTCGSigner refuses it before anything is built.
	for _, purpose := range []tcgCredentialPurpose{tcgPurposeAttestation, tcgPurposeDeviceIdentity} {
		_, _, _, err := testCA.resolveTCGSigner(context.Background(), request, purpose)
		require.ErrorIs(t, err, ErrEndorsementIssuerEKOnly)
	}
	// Issuer.Sign refuses it too, whichever path built the template.
	_, err := issuer.Sign(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "ak-refused"}}, generateTestECDSAKey(t).Public())
	require.ErrorIs(t, err, ErrEndorsementIssuerEKOnly)
}

// rootSignedEK issues an EK certificate directly from testCA's root, the
// chain a relying party must refuse when it trusts the endorsement
// intermediate rather than the root.
func rootSignedEK(t *testing.T, testCA *CA) *x509.Certificate {
	t.Helper()
	rootIdentity := testCA.config.RootIdentity()
	var signer crypto.Signer
	signer, rootCert, err := testCA.IssuerForIdentity(context.Background(), rootIdentity.Subject.CommonName)
	require.NoError(t, err)
	profile, err := testCA.profiles.Get(ProfileNameTCGEndorsementKey)
	require.NoError(t, err)
	ek, err := (&Issuer{Signer: signer, Certificate: rootCert}).Issue(rand.Reader, &CertificateSpec{
		Serial:    big.NewInt(time.Now().UnixNano()),
		Subject:   pkix.Name{CommonName: "ek-root-signed"},
		NotBefore: time.Now().Add(-time.Minute),
		NotAfter:  time.Now().Add(time.Hour),
		PublicKey: generateTestECDSAKey(t).Public(),
		Profile:   profile,
		Request:   &CertificateRequest{Subject: Subject{CommonName: "ek-root-signed"}},
	})
	require.NoError(t, err)
	return ek
}

func TestEKTrustAnchors_EndorsementIntermediateNotRoot(t *testing.T) {
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	endorsement, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)

	// Manufacturer roots (one software stand-in) plus the exposed
	// endorsement intermediate; never this CA's root.
	manufacturerRoot, _ := newTestEKRoot(t, "Manufacturer Root")
	testCA.config.TCGConfig = trustAnchorsFile(t, manufacturerRoot, endorsement)

	t.Run("EK chaining to the endorsement intermediate verifies", func(t *testing.T) {
		require.NoError(t, testCA.verifyEKCertificateChain(issueDefaultEK(t, testCA), nil))
	})

	t.Run("the endorsement intermediate itself is not a device EK", func(t *testing.T) {
		err := testCA.verifyEKCertificateChain(endorsement, nil)
		require.ErrorIs(t, err, ErrTCGEKCertUntrusted)
	})

	t.Run("EK chaining only to the root is refused", func(t *testing.T) {
		err := testCA.verifyEKCertificateChain(rootSignedEK(t, testCA), nil)
		require.ErrorIs(t, err, ErrTCGEKCertUntrusted)
	})

	t.Run("IAK/IDevID CSR carrying the endorsed EK enrolls", func(t *testing.T) {
		device := buildSoftwareTCGCSRWithEKCert(t, softwareCSRModel, softwareCSRSerial, issueDefaultEK(t, testCA).Raw)
		iakDER, idevidDER, err := testCA.SignTCGCSRIDevID(context.Background(), device.csr, &CertificateRequest{
			TenantID: testTenant,
			Subject:  Subject{CommonName: softwareCSRModel + "-" + softwareCSRSerial},
		})
		require.NoError(t, err)
		assert.NotEmpty(t, iakDER)
		assert.NotEmpty(t, idevidDER)
	})

	t.Run("IAK/IDevID CSR carrying a root-signed EK is refused", func(t *testing.T) {
		device := buildSoftwareTCGCSRWithEKCert(t, softwareCSRModel, softwareCSRSerial, rootSignedEK(t, testCA).Raw)
		_, _, err := testCA.SignTCGCSRIDevID(context.Background(), device.csr, &CertificateRequest{
			TenantID: testTenant,
			Subject:  Subject{CommonName: softwareCSRModel + "-" + softwareCSRSerial},
		})
		require.ErrorIs(t, err, ErrTCGEKCertUntrusted)
	})
}

func TestValidate_EndorsementIdentity(t *testing.T) {
	endorsementIndex := func(cfg *MultiIdentityCAConfig) int {
		for i := range cfg.Identity {
			if cfg.Identity[i].IsEndorsementIssuer() {
				return i
			}
		}
		t.Fatal("no endorsement identity")
		return -1
	}

	require.NoError(t, defaultEndorsementTestConfig().Validate())

	cases := map[string]func(cfg *MultiIdentityCAConfig){
		"unknown purpose": func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[endorsementIndex(cfg)].Purpose = "tls"
		},
		"root carries the purpose": func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[0].Purpose = IdentityPurposeTPMEndorsement
		},
		"two endorsement identities": func(cfg *MultiIdentityCAConfig) {
			withTestEndorsementIdentity(cfg)
		},
		"selected as the issuing CA": func(cfg *MultiIdentityCAConfig) {
			cfg.SelectedCA = endorsementIndex(cfg)
		},
		"path length above zero": func(cfg *MultiIdentityCAConfig) {
			i := endorsementIndex(cfg)
			cfg.Identity[i].MaxPathLengthZero = false
			cfg.Identity[i].MaxPathLength = 1
		},
		"common name shared with the TLS intermediate": func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[endorsementIndex(cfg)].Subject.CommonName = "Intermediate CA"
		},
		"parent other than the root": func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[endorsementIndex(cfg)].ParentCA = "Intermediate CA"
		},
		"parent of another identity": func(cfg *MultiIdentityCAConfig) {
			keys := DefaultKeyConfig()
			cfg.Identity = append(cfg.Identity, Identity{
				Subject:  Subject{CommonName: "Below Endorsement", Organization: "Organization", Country: "US"},
				Valid:    DefaultIntermediateValidityYears,
				Keys:     keys,
				ParentCA: cfg.Identity[endorsementIndex(cfg)].Subject.CommonName,
			})
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := defaultEndorsementTestConfig()
			mutate(cfg)
			require.Error(t, cfg.Validate())
		})
	}
}

func TestNewFromMultiIdentityConfig_EndorsementRequiresStores(t *testing.T) {
	backend, cs := newB9Backend(t)
	factory := func(string, types.StoreType) (xkms.Backend, error) { return backend, nil }
	params := func() *MultiIdentityParams {
		return &MultiIdentityParams{
			Config:          defaultEndorsementTestConfig(),
			KeyStore:        backend,
			CertStore:       cs,
			RevocationStore: storage.NewMemory(),
			BackendForStore: factory,
		}
	}

	noCertStore := params()
	noCertStore.CertStore = nil
	_, err := NewFromMultiIdentityConfig(noCertStore)
	require.ErrorIs(t, err, ErrCertStoreRequired)

	noKeyStore := params()
	noKeyStore.KeyStore = nil
	_, err = NewFromMultiIdentityConfig(noKeyStore)
	require.ErrorIs(t, err, ErrKeyStoreRequired)

	_, err = NewFromMultiIdentityConfig(params())
	require.NoError(t, err)
}

func TestNewFromMultiIdentityConfig_EndorsementKeepsPerIdentityKeystores(t *testing.T) {
	// Root and TLS intermediate in one software store, the endorsement
	// intermediate in another of the same type.
	rootBackend, cs := newB9Backend(t)
	endorsementBackend, _ := newB9Backend(t)
	cfg := defaultEndorsementTestConfig()
	endorsementCN := cfg.EndorsementIdentity().Subject.CommonName
	factory := func(cn string, _ types.StoreType) (xkms.Backend, error) {
		if cn == endorsementCN {
			return endorsementBackend, nil
		}
		return rootBackend, nil
	}
	got, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:          cfg,
		KeyStore:        rootBackend,
		CertStore:       cs,
		RevocationStore: storage.NewMemory(),
		BackendForStore: factory,
	})
	require.NoError(t, err)
	testCA := got.(*CA)
	require.NoError(t, testCA.Init(context.Background()))

	ctx := context.Background()
	for _, tc := range []struct {
		identity *Identity
		in, out  xkms.Backend
	}{
		{cfg.RootIdentity(), rootBackend, endorsementBackend},
		{cfg.IssuingIdentity(), rootBackend, endorsementBackend},
		{cfg.EndorsementIdentity(), endorsementBackend, rootBackend},
	} {
		attrs, err := testCA.getCAKeyAttributes(ctx, tc.identity)
		require.NoError(t, err)
		_, err = tc.in.Signer(ctx, attrs)
		require.NoError(t, err, "%s key in its own store", tc.identity.Subject.CommonName)
		_, err = tc.out.Signer(ctx, attrs)
		require.Error(t, err, "%s key not in the other store", tc.identity.Subject.CommonName)
	}
	ek := issueDefaultEK(t, testCA)
	endorsement, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.NoError(t, ek.CheckSignatureFrom(endorsement))
}
