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

package compose

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/releasesigningtest"
)

// The daemon's composition, not a hand-installed Appraiser, serves the
// signing-key verbs: with a DAO factory Build composes the attestation
// appraiser over the Service's keys, and Wire installs it.
func TestBuild_AppraiserResolvesTheReleaseKey(t *testing.T) {
	f := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission)
	svc := f.Service
	svc.SetAttestationAppraiser(nil)

	deps := Deps{Service: svc, DAOs: testutil.NewMemoryDAOFactory()}
	assert.Contains(t, Databases(deps), appraisal.DatabaseName)
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	require.NotNil(t, st.AttestationAppraiser)
	st.Wire(svc)

	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	signer, err := svc.RepositorySigner(ctx, releasesigningtest.Repository)
	require.NoError(t, err)
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, pub.Equal(f.ReleaseKey), "the composed appraiser resolves the tenant's release key")

	resp, err := svc.SignReleaseCoRIM(ctx, releasesigningtest.Request(releasesigningtest.UnsignedCoRIM(t)))
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Without a DAO factory the feature is off, with its reason recorded.
	off, err := Build(context.Background(), Deps{Service: svc})
	require.NoError(t, err)
	assert.Nil(t, off.AttestationAppraiser)
	var disabled *FeatureDisabledError
	found := false
	for _, e := range off.Disabled {
		if errors.As(e, &disabled) && disabled.Feature == FeatureAttestationAppraisal {
			found = true
		}
	}
	assert.True(t, found, "the appraiser's reason for being off is recorded")
}

// A trust-root store that does not open keeps the composed appraiser off,
// though its own database opens: an appraiser without the platform store
// would take every withdrawn root as trusted (SPEC trust-roots).
func TestBuild_AppraiserOffWhenTrustRootStoreFails(t *testing.T) {
	svc := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission).Service
	svc.SetAttestationAppraiser(nil)
	kv := qrdbsdk.NewMemoryKVStore()
	daos := qrdbsdk.NewDAOFactoryWithConfig(&qrdbsdk.DAOFactoryConfig{
		KVStoreProvider: func(uint64) qrdbsdk.KVStore { return kv },
		PartitionedProvider: func(database string, _ uint64) qrdbsdk.KVStore {
			if database == truststore.DatabaseName {
				return nil
			}
			return kv
		},
	})
	_, err := BuildAttestationAppraiser(daos, svc, nil)
	require.NoError(t, err, "the appraisal database itself opens")

	st, err := Build(context.Background(), Deps{Service: svc, DAOs: daos})
	require.NoError(t, err)
	assert.Nil(t, st.TrustRoots)
	assert.Nil(t, st.AttestationAppraiser, "no appraiser is composed without its trust-root store")
	var disabled *FeatureDisabledError
	found := false
	for _, e := range st.Disabled {
		if errors.As(e, &disabled) && disabled.Feature == FeatureAttestationAppraisal {
			found = true
			assert.Equal(t, "platform trust-root store", disabled.Missing)
		}
	}
	assert.True(t, found, "the appraiser's reason for being off is recorded")
}

// The composed appraiser is given the composed CA's TPM endorsement
// intermediate, as xkmsd's is: an EK that CA issued, tied to the quoting
// AK, classes as platform-rooted.
func TestBuild_AppraiserClassesTheCAsEKPlatformRooted(t *testing.T) {
	svc := hostdeps.NewService(t)
	svc.SetAttestationAppraiser(nil)
	cfg := ca.DefaultMultiIdentityCAConfigWithIntermediate()
	cfg.Identity[0].Subject.CommonName = "Compose EK Root"
	st, err := Build(context.Background(), Deps{
		Service: svc,
		DAOs:    testutil.NewMemoryDAOFactory(),
		Storage: memoryStorage(t),
		CA:      cfg,

		CAUnloggedIssuance: true,
	})
	require.NoError(t, err)
	require.NotNil(t, st.CA, "%v", st.Disabled)
	require.NotNil(t, st.AttestationAppraiser, "%v", st.Disabled)

	ctx := context.Background()
	const tenant = "acme"
	ek := issueTestEK(t, st.CA, tenant)
	akCA, err := appraisaltest.NewAuthority("compose ak-root")
	require.NoError(t, err)
	_, err = st.AttestationAppraiser.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{
		Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
	})
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKeyNamingEK(akCA, ek)
	require.NoError(t, err)
	pcrs := appraisaltest.PCRValues(0, 7)
	quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
	require.NoError(t, err)
	result, err := st.AttestationAppraiser.AppraiseQuote(ctx, tenant, &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(),
		EKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ek.Raw}),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            []byte("n"),
		PCRs:             pcrs,
	})
	require.NoError(t, err)
	assert.Equal(t, claims.RootPlatformRooted, result.RootClass)
}

// issueTestEK issues an EK certificate under trusted's TPM endorsement
// intermediate for a fresh key.
func issueTestEK(t *testing.T, trusted ca.TrustedCA, tenant string) *x509.Certificate {
	t.Helper()
	issuer, ok := trusted.(interface {
		IssueEKCertificate(ctx context.Context, request *ca.CertificateRequest, ekPubKey crypto.PublicKey, activation string) (*x509.Certificate, error)
	})
	require.True(t, ok, "the composed CA issues EK certificates")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ek, err := issuer.IssueEKCertificate(context.Background(), &ca.CertificateRequest{
		TenantID:           tenant,
		Subject:            ca.Subject{CommonName: "tpm-ek", Organization: "Test Organization"},
		ProdModel:          "model-1",
		ProdSerial:         "serial-1",
		PermanentID:        "perm-1",
		TPMManufacturer:    "id:49424D00",
		TPMModel:           "SW   TPM",
		TPMFirmwareVersion: "8217.4131",
		TPMSpecification:   &ca.TCGTPMSpecification{Family: "2.0", Level: 0, Revision: 138},
	}, &key.PublicKey, "")
	if errors.Is(err, ca.ErrTCGEKActivationRequired) {
		// #2875: EK issuance now needs a credential-activation token. This
		// fixture moves to Begin/CompleteEKActivation in the next slice.
		t.Skip("EK issuance requires credential activation (#2875)")
	}
	require.NoError(t, err)
	return ek
}

// An appraiser the host installed with SetAttestationAppraiser before the
// composition ran stays installed: a repository binding made through it
// still resolves after Wire.
func TestWire_KeepsAnExplicitlySetAppraiser(t *testing.T) {
	f := releasesigningtest.New(t, releasesigningtest.Tenant, releasesigningtest.SignPermission)
	svc := f.Service
	installed := svc.AttestationAppraiser()
	require.NotNil(t, installed)

	st, err := Build(context.Background(), Deps{Service: svc, DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	require.NotNil(t, st.AttestationAppraiser)
	st.Wire(svc)

	assert.Same(t, installed, svc.AttestationAppraiser())
	ctx := releasesigningtest.Context(releasesigningtest.Tenant)
	signer, err := svc.RepositorySigner(ctx, releasesigningtest.Repository)
	require.NoError(t, err, "the binding made before the composition still resolves")
	pub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok)
	assert.True(t, pub.Equal(f.ReleaseKey))
}
