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

package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// Tests for the PR #3112 review findings on the TPM endorsement
// intermediate (row #2874).

func newMemoryTestBackend(t *testing.T) xkms.Backend {
	t.Helper()
	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	return backend
}

func newMemoryTestCertStore(t *testing.T) certstore.CertStore {
	t.Helper()
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	return cs
}

// reloadClusterTestCA builds a second CA over the stores a first one
// initialized and runs Load, as a restarted node does.
func reloadClusterTestCA(t *testing.T, cfg *MultiIdentityCAConfig, backend xkms.Backend, cs certstore.CertStore) (*CA, error) {
	t.Helper()
	reloaded := &CA{
		config:           cfg,
		keyStore:         backend,
		keystoreMap:      map[types.StoreType]xkms.Backend{types.StoreSoftware: backend},
		certStore:        cs,
		revocationStore:  storage.NewMemory(),
		unloggedIssuance: true,
		revocations:      make(map[string]*RevocationInfo),
		serialGen:        NewSerialGenerator(NewMemoryStorage()),
		profiles:         NewDefaultProfileRegistry(),
	}
	return reloaded, reloaded.Load(context.Background())
}

// forgedEndorsementCert is a self-signed CA certificate that carries the
// endorsement intermediate's common name and the tcg-kp-EKCertificate EKU
// but was never signed by the root.
func forgedEndorsementCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	key := generateTestECDSAKey(t)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(4242),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{OIDTCGKpEKCertificate},
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// P0: the endorsement trust anchor is the certificate Init verified, not
// whatever the CN-keyed certificate store holds later.
func TestEndorsementIssuer_ReplacedStoreRecordIsNotTrusted(t *testing.T) {
	cfg := defaultEndorsementTestConfig()
	testCA, backend, cs := newClusterTestCA(t, cfg)
	original, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)

	cn := cfg.EndorsementIdentity().Subject.CommonName
	require.NoError(t, cs.StoreCertificate(forgedEndorsementCert(t, cn)))

	got, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.Equal(t, original.Raw, got.Raw)

	ek := issueDefaultEK(t, testCA)
	require.NoError(t, ek.CheckSignatureFrom(original))

	_, err = reloadClusterTestCA(t, cfg, backend, cs)
	require.ErrorIs(t, err, ErrEndorsementIssuerInvalid)
}

// P1 ca.go:1608: the shipped default config leaves every key type unset;
// Init and Load must resolve the root signer the way they stored it.
func TestDefaultConfig_UnmodifiedInitsAndLoads(t *testing.T) {
	testCA, backend, cs := newClusterTestCA(t, DefaultMultiIdentityCAConfigWithIntermediate())
	ek := issueDefaultEK(t, testCA)
	issuer, err := testCA.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.NoError(t, ek.CheckSignatureFrom(issuer))

	reloaded, err := reloadClusterTestCA(t, DefaultMultiIdentityCAConfigWithIntermediate(), backend, cs)
	require.NoError(t, err)
	got, err := reloaded.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.Equal(t, issuer.Raw, got.Raw)
}

// P1 tcg.go:587: a caller-supplied issuer must be an endorsement CA whose
// key is the signer's.
func TestIssueEKCertificate_ExternalIssuerPurposeChecked(t *testing.T) {
	testCA := setupTestCA(t)
	signerKey := generateTestECDSAKey(t)

	t.Run("generic CA refused", func(t *testing.T) {
		request := createTestCertRequest(t, signerKey, createSelfSignedCACert(t, signerKey))
		_, err := issueEKActivated(t, testCA, context.Background(), request, generateTestECDSAKey(t).Public())
		require.ErrorIs(t, err, ErrEndorsementIssuerPurpose)
	})
	t.Run("signer key differs from the issuer's", func(t *testing.T) {
		request := createTestCertRequest(t, signerKey, createSelfSignedEndorsementCACert(t, generateTestECDSAKey(t)))
		_, err := issueEKActivated(t, testCA, context.Background(), request, generateTestECDSAKey(t).Public())
		require.ErrorIs(t, err, ErrEndorsementIssuerPurpose)
	})
}

// P1 issuance.go:410: ExtraExtensions may not replace the basic
// constraints, key usage or extended key usage the check approved.
func TestEndorsementIssuer_RefusesProfileOwnedExtraExtensions(t *testing.T) {
	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	issuer := endorsementIssuer(t, testCA)

	caBC, err := asn1.Marshal(struct {
		IsCA bool `asn1:"optional"`
	}{IsCA: true})
	require.NoError(t, err)
	serverEKU, err := asn1.Marshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 1}})
	require.NoError(t, err)
	keyUsage, err := asn1.Marshal(asn1.BitString{Bytes: []byte{0x04}, BitLength: 6})
	require.NoError(t, err)

	for name, ext := range map[string]pkix.Extension{
		"basic constraints":  {Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: caBC},
		"key usage":          {Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: keyUsage},
		"extended key usage": {Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: serverEKU},
	} {
		t.Run(name, func(t *testing.T) {
			template := &x509.Certificate{
				SerialNumber:       big.NewInt(77),
				Subject:            pkix.Name{CommonName: "ek-override"},
				NotBefore:          time.Now().Add(-time.Hour),
				NotAfter:           time.Now().Add(time.Hour),
				KeyUsage:           x509.KeyUsageKeyEncipherment,
				UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDTCGKpEKCertificate},
				ExtraExtensions:    []pkix.Extension{ext},
			}
			_, err := issuer.Sign(rand.Reader, template, generateTestECDSAKey(t).Public())
			require.ErrorIs(t, err, ErrProfileExtensionOverride)
		})
	}
}

// P1 profiles.go:80: the endorsement CA profile is internal; SignCSR
// cannot name it.
func TestProfileRegistry_OmitsTPMEndorsementCA(t *testing.T) {
	_, err := NewDefaultProfileRegistry().Get(ProfileNameTPMEndorsementCA)
	require.Error(t, err)

	testCA, _, _ := newClusterTestCA(t, defaultEndorsementTestConfig())
	_, err = testCA.SignCSR(context.Background(), generateTestCSRPEM(t, "sub-ca"), &SignOptions{Profile: ProfileNameTPMEndorsementCA})
	require.Error(t, err)
}

// P1 ca.go:967: Load provisions an endorsement intermediate a CA created
// before it existed, under the existing root, and keeps it on later loads.
func TestLoad_ProvisionsMissingEndorsementIntermediate(t *testing.T) {
	withoutEK := defaultEndorsementTestConfig()
	withoutEK.Identity = withoutEK.Identity[:2]
	first, backend, cs := newClusterTestCA(t, withoutEK)
	rootSerial := first.rootCert.SerialNumber

	reloaded, err := reloadClusterTestCA(t, defaultEndorsementTestConfig(), backend, cs)
	require.NoError(t, err)
	require.Zero(t, rootSerial.Cmp(reloaded.rootCert.SerialNumber))
	issuer, err := reloaded.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.NoError(t, issuer.CheckSignatureFrom(reloaded.rootCert))
	require.True(t, isEndorsementIssuer(issuer))

	again, err := reloadClusterTestCA(t, defaultEndorsementTestConfig(), backend, cs)
	require.NoError(t, err)
	stored, err := again.EndorsementIssuerCertificate()
	require.NoError(t, err)
	require.Equal(t, issuer.Raw, stored.Raw)
}

// P1 ca.go:1708: SelectedCA 0 issues from the root, with the root's key
// and the root's certificate.
func TestSelectedCARoot_IssuesFromRootWithIntermediates(t *testing.T) {
	cfg := defaultEndorsementTestConfig()
	cfg.SelectedCA = 0
	testCA, _, _ := newClusterTestCA(t, cfg)

	issuing, err := testCA.CACertificate()
	require.NoError(t, err)
	require.Equal(t, testCA.rootCert.Raw, issuing.Raw)

	leaf, err := testCA.SignCSR(context.Background(), generateTestCSRPEM(t, "leaf.example.com"), &SignOptions{TenantID: testTenant})
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(testCA.rootCert))
}

// P1 ca.go:758: two identities whose keys share a store type keep the
// backends BackendForStore gave each of them.
func TestNewHierarchicalCA_RoutesKeysPerIdentity(t *testing.T) {
	cfg := defaultEndorsementTestConfig()
	rootBackend := newMemoryTestBackend(t)
	otherBackend := newMemoryTestBackend(t)
	rootCN := cfg.Identity[0].Subject.CommonName

	trusted, err := NewHierarchicalCA(&MultiIdentityParams{
		Config:           cfg,
		KeyStore:         rootBackend,
		CertStore:        newMemoryTestCertStore(t),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		BackendForStore: func(cn string, _ types.StoreType) (xkms.Backend, error) {
			if cn == rootCN {
				return rootBackend, nil
			}
			return otherBackend, nil
		},
	})
	require.NoError(t, err)
	testCA, ok := trusted.(*CA)
	require.True(t, ok)
	ctx := context.Background()
	require.NoError(t, testCA.Init(ctx))

	rootAttrs, err := testCA.getCAKeyAttributes(ctx, cfg.RootIdentity())
	require.NoError(t, err)
	_, err = rootBackend.Signer(ctx, rootAttrs)
	require.NoError(t, err)
	_, err = otherBackend.Signer(ctx, rootAttrs)
	require.Error(t, err)

	issuingAttrs, err := testCA.getCAKeyAttributes(ctx, cfg.IssuingIdentity())
	require.NoError(t, err)
	_, err = otherBackend.Signer(ctx, issuingAttrs)
	require.NoError(t, err)
	_, err = rootBackend.Signer(ctx, issuingAttrs)
	require.Error(t, err)
}

// P1 ca.go:667: the key and certificate stores are required.
func TestNewHierarchicalCA_RequiresStores(t *testing.T) {
	backend := newMemoryTestBackend(t)
	params := func() *MultiIdentityParams {
		return &MultiIdentityParams{
			Config:           defaultEndorsementTestConfig(),
			KeyStore:         backend,
			CertStore:        newMemoryTestCertStore(t),
			RevocationStore:  storage.NewMemory(),
			UnloggedIssuance: true,
			BackendForStore:  func(string, types.StoreType) (xkms.Backend, error) { return backend, nil },
		}
	}

	noKeys := params()
	noKeys.KeyStore = nil
	_, err := NewHierarchicalCA(noKeys)
	require.ErrorIs(t, err, ErrKeyStoreRequired)

	noCerts := params()
	noCerts.CertStore = nil
	_, err = NewHierarchicalCA(noCerts)
	require.ErrorIs(t, err, ErrCertStoreRequired)
}
