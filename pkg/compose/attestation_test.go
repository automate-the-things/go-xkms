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
	"crypto/x509"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// A self-built host (Build then Wire, as the API module does) registers the
// attestation routes, so the composition must wire their appraiser too: a
// verb answered through the Service is served, never ErrNotConfigured.
func TestBuild_WiresTheAttestationAppraiser(t *testing.T) {
	svc := hostdeps.NewService(t)
	st, err := Build(context.Background(), fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.AttestationAppraiser)

	st.Wire(svc)
	require.Same(t, st.AttestationAppraiser, svc.AttestationAppraiser())

	listed, err := svc.ListAttestationEndorsements(platformCtx(), &appraisal.ListEndorsementsRequest{})
	require.NoError(t, err)
	require.Empty(t, listed.Endorsements)
}

// composedAKAppraisal endorses an AK CA and golden reference values through
// svc, the way an operator does, and returns the CA and an appraisal of a
// quote its attestation key signs, answered by the appraiser svc serves.
func composedAKAppraisal(t *testing.T, svc *xkms.XKMSService) (*appraisaltest.Authority, func() (*appraisal.AttestationResult, error)) {
	t.Helper()
	akCA, appraiseOn := composedAKAppraisalOn(t, svc)
	return akCA, func() (*appraisal.AttestationResult, error) { return appraiseOn(svc) }
}

// composedAKAppraisalOn is composedAKAppraisal whose appraisal is answered
// by the appraiser of the service it is given.
func composedAKAppraisalOn(t *testing.T, svc *xkms.XKMSService) (*appraisaltest.Authority, func(*xkms.XKMSService) (*appraisal.AttestationResult, error)) {
	t.Helper()
	ctx := platformCtx()
	akCA, err := appraisaltest.NewAuthority("AK CA")
	require.NoError(t, err)
	rvCA, err := appraisaltest.NewAuthority("Reference Value CA")
	require.NoError(t, err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	require.NoError(t, err)
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)
	_, err = svc.PutAttestationEndorsement(ctx, &appraisal.PutEndorsementRequest{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = svc.PutAttestationEndorsement(ctx, &appraisal.PutEndorsementRequest{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = svc.PutAttestationReferenceValues(ctx, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
	require.NoError(t, err)
	return akCA, func(on *xkms.XKMSService) (*appraisal.AttestationResult, error) {
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		return on.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
			Nonce: []byte("n"), PCRs: pcrs, ReferenceValues: "golden",
		})
	}
}

// After Wire, the composed appraiser itself reads only the service's
// trust-root store: a replacement carrying a withdrawal is judged by, and
// once the service holds no store an appraisal fails with
// appraisal.ErrStoreUnavailable rather than falling back to the store Build
// composed, which still holds the root the replacement withdrew.
func TestBuild_WiredAppraiserNeverFallsBackToTheComposedStore(t *testing.T) {
	ctx := context.Background()
	svc := hostdeps.NewService(t)
	st, err := Build(ctx, fullDeps(t, svc))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	require.NotNil(t, st.AttestationAppraiser)
	st.Wire(svc)
	require.Same(t, st.AttestationAppraiser, svc.AttestationAppraiser())
	akCA, appraise := composedAKAppraisal(t, svc)
	require.NoError(t, st.TrustRoots.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))

	result, err := appraise()
	require.NoError(t, err)
	require.True(t, result.Verified, "the composed appraiser does not verify a current root: %+v", result.Checks)

	replacement, err := truststore.NewDAOStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	t.Cleanup(func() { _ = replacement.Close() })
	require.NoError(t, replacement.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
	require.NoError(t, replacement.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
	svc.SetTrustRootStore(replacement)
	result, err = appraise()
	require.NoError(t, err)
	require.False(t, result.Verified, "the composed appraiser ignored the replacement's withdrawal")

	svc.SetTrustRootStore(nil)
	_, err = appraise()
	require.ErrorIs(t, err, appraisal.ErrStoreUnavailable)
}

// Wiring the same stores into a second service leaves the first service's
// appraiser reading the first service's trust-root store, and gives the
// second service an appraiser of its own that reads the second service's
// store: a withdrawal the second service's store holds is refused on the
// second service's appraisals and does not reach the first service's.
func TestStores_WireSecondServiceKeepsTheFirstAppraiser(t *testing.T) {
	ctx := context.Background()
	first := hostdeps.NewService(t)
	st, err := Build(ctx, fullDeps(t, first))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, st.Close()) })
	st.Wire(first)
	akCA, appraiseOn := composedAKAppraisalOn(t, first)
	require.NoError(t, st.TrustRoots.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))

	second := hostdeps.NewService(t)
	st.Wire(second)
	require.NotNil(t, second.AttestationAppraiser())
	require.NotSame(t, first.AttestationAppraiser(), second.AttestationAppraiser(), "both services share one appraiser bound to the first service's store")
	result, err := appraiseOn(second)
	require.NoError(t, err)
	require.True(t, result.Verified, "the second service does not verify a root its store holds: %+v", result.Checks)

	replacement, err := truststore.NewDAOStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	t.Cleanup(func() { _ = replacement.Close() })
	require.NoError(t, replacement.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
	require.NoError(t, replacement.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
	second.SetTrustRootStore(replacement)

	result, err = appraiseOn(first)
	require.NoError(t, err)
	require.True(t, result.Verified, "the second service's store judged the first service's appraisal: %+v", result.Checks)
	result, err = appraiseOn(second)
	require.NoError(t, err)
	require.False(t, result.Verified, "the second service accepted a root its own store withdrew")
}

// A trust-root database that fails to build turns off the trust-root store
// only: the appraiser is still composed, so endorsement and reference-value
// administration is served, and an appraisal, which cannot tell a withdrawn
// root from a current one without the store, fails with
// appraisal.ErrStoreUnavailable.
func TestBuild_TrustRootFailureKeepsAttestationAdministration(t *testing.T) {
	svc := hostdeps.NewService(t)
	require.Nil(t, svc.TrustRootStore())
	deps := fullDeps(t, svc)
	kv := qrdbsdk.NewMemoryKVStore()
	deps.DAOs = qrdbsdk.NewDAOFactoryWithConfig(&qrdbsdk.DAOFactoryConfig{
		KVStoreProvider: func(uint64) qrdbsdk.KVStore { return kv },
		PartitionedProvider: func(database string, _ uint64) qrdbsdk.KVStore {
			if database == truststore.DatabaseName {
				return nil
			}
			return kv
		},
	})
	st, err := Build(context.Background(), deps)
	require.NoError(t, err)
	t.Cleanup(func() { _ = st.Close() })
	require.Nil(t, st.TrustRoots, "the trust-root database is not served")
	require.NotNil(t, st.AttestationAppraiser, "a trust-root failure turned off attestation administration")
	st.Wire(svc)

	_, appraise := composedAKAppraisal(t, svc)
	_, err = appraise()
	require.ErrorIs(t, err, appraisal.ErrStoreUnavailable)
	var off bool
	for _, reason := range st.Disabled {
		var disabled *FeatureDisabledError
		if errors.As(reason, &disabled) && disabled.Feature == FeatureAttestationAppraisal {
			off = true
		}
	}
	require.False(t, off, "the appraiser was turned off: %v", st.Disabled)
}

// An appraiser built with no service and no composed store has no store to
// read the platform withdrawals from: its reads fail with
// appraisal.ErrStoreUnavailable rather than the appraiser judging as though
// no root were withdrawn.
func TestBuildAttestationAppraiser_NoServiceStillReadsWithdrawals(t *testing.T) {
	backend := storage.NewMemory()
	t.Cleanup(func() { _ = backend.Close() })
	kv, err := kvadapter.New(backend)
	require.NoError(t, err)
	appraiser, err := BuildAttestationAppraiser(dao.NewStoreFactory(kv), nil, nil)
	require.NoError(t, err)

	ctx := context.Background()
	const tenant = "acme"
	akCA, err := appraisaltest.NewAuthority("AK CA")
	require.NoError(t, err)
	rvCA, err := appraisaltest.NewAuthority("Reference Value CA")
	require.NoError(t, err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	require.NoError(t, err)
	ak, err := appraisaltest.IssueAttestationKey(akCA, true)
	require.NoError(t, err)
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)
	_, err = appraiser.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = appraiser.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = appraiser.PutReferenceValues(ctx, tenant, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
	require.NoError(t, err)

	quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
	require.NoError(t, err)
	_, err = appraiser.AppraiseQuote(ctx, tenant, &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: []byte("n"), PCRs: pcrs, ReferenceValues: "golden",
	})
	require.ErrorIs(t, err, appraisal.ErrStoreUnavailable, "the built appraiser judged as though no root were withdrawn")
}
