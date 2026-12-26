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
	"math/big"
	"testing"
	"time"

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
	cfg := DefaultMultiIdentityCAConfigWithIntermediate()
	for i := range cfg.Identity {
		cfg.Identity[i].Keys[0].KeyType = "CA"
	}
	return cfg
}

// issueDefaultEK issues an EK certificate from testCA's own issuers.
func issueDefaultEK(t *testing.T, testCA *CA) *x509.Certificate {
	t.Helper()
	ek, err := issueEKActivated(t, testCA, context.Background(), withTestEKTPM(&CertificateRequest{
		TenantID:        testTenant,
		Subject:         Subject{CommonName: "ek-default"},
		TPMManufacturer: softwareCSRManufacturer,
	}), generateTestECDSAKey(t).Public())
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
	_, err := issueEKActivated(t, testCA, context.Background(), &CertificateRequest{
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
	})
}

func TestEndorsementIntermediate_TenantSignerIsRefusedForAK(t *testing.T) {
	// A caller handing the endorsement intermediate's key to an AK path is
	// refused at signing, whichever path built the template. The exported
	// IssueAKCertificate refuses earlier, for want of a residency proof, so
	// the issuance below the proof is called directly.
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	issuer := endorsementIssuer(t, testCA)

	_, err := testCA.issueAKCertificate(context.Background(), &CertificateRequest{
		TenantID:   testTenant,
		Subject:    Subject{CommonName: "ak-refused"},
		Signer:     issuer.Signer,
		IssuerCert: issuer.Certificate,
	}, generateTestECDSAKey(t).Public())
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
		"common name shared with the issuing intermediate": func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[endorsementIndex(cfg)].Subject.CommonName = cfg.Identity[1].Subject.CommonName
		},
		"common name shared with the root": func(cfg *MultiIdentityCAConfig) {
			cfg.Identity[endorsementIndex(cfg)].Subject.CommonName = cfg.Identity[0].Subject.CommonName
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
