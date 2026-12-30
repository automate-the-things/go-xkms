package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// signedTrustRootList returns a list of roots for purpose at sequence,
// signed by key, and the authority that verifies it.
func signedTrustRootList(t *testing.T, key *ecdsa.PrivateKey, cert *x509.Certificate, purpose truststore.CertPurpose, sequence uint64, roots ...*x509.Certificate) []byte {
	t.Helper()
	list := truststore.RootList{Purpose: purpose, Sequence: sequence, IssuedAt: time.Now().UTC()}
	for _, root := range roots {
		list.Roots = append(list.Roots, root.Raw)
	}
	payload, err := json.Marshal(list)
	require.NoError(t, err)
	digest := sha256.Sum256(dsse.PAE(truststore.RootListPayloadType, payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	signed, err := json.Marshal(dsse.Envelope{
		PayloadType: truststore.RootListPayloadType, Payload: payload,
		Signatures: []dsse.Signature{{KeyID: truststore.Fingerprint(cert), Sig: sig}},
	})
	require.NoError(t, err)
	return signed
}

// The appraiser xkmsd serves consults the daemon's own trust-root store: a
// signed list applied to that store withdraws a tenant's ak-root
// endorsement it dropped, and the served appraisal reports the list
// position it judged by (docs/SPEC.md trust-root-list-sync, #3105).
func TestServer_AppraisalHonoursSignedTrustRootList(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	store := svc.TrustRootStore()
	require.NotNil(t, store, "xkmsd serves a trust-root store")
	ctx := context.Background()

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

	appraise := func() *appraisal.AttestationResult {
		t.Helper()
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		result, err := svc.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
			Nonce: []byte("n"), PCRs: pcrs, ReferenceValues: "golden",
		})
		require.NoError(t, err)
		return result
	}

	require.NoError(t, store.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
	before := appraise()
	require.True(t, before.Verified, "before any list: %+v", before)
	assert.Empty(t, before.TrustRootLists)

	authKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "list authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &authKey.PublicKey, authKey)
	require.NoError(t, err)
	authCert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	authority := truststore.RootListAuthority{Purpose: truststore.PurposeTPMManufacturer, Certificate: authCert}

	other, err := appraisaltest.NewAuthority("Other TPM root")
	require.NoError(t, err)
	pos, err := store.ApplyRootList(ctx, authority, signedTrustRootList(t, authKey, authCert, truststore.PurposeTPMManufacturer, 1, other.Certificate))
	require.NoError(t, err)

	after := appraise()
	assert.False(t, after.Verified, "an ak-root the signed list withdrew still verified: %+v", after)
	for _, check := range after.Checks {
		if check.Name == appraisal.AppraisalCheckAKCertificate {
			assert.NotEqual(t, appraisal.AppraisalPass, check.Outcome)
		}
	}
	assert.Equal(t, []truststore.RootListPosition{pos}, after.TrustRootLists)
}

// The appraiser resolves the service's trust-root store on each appraisal:
// a store wired in place of the first one is the store a withdrawal is read
// from, so a root removed from the active store chains no attestation key.
func TestServer_AppraisalReadsReplacedTrustRootStore(t *testing.T) {
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := context.Background()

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
	appraise := func() *appraisal.AttestationResult {
		t.Helper()
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		result, err := svc.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
			Nonce: []byte("n"), PCRs: pcrs, ReferenceValues: "golden",
		})
		require.NoError(t, err)
		return result
	}
	require.True(t, appraise().Verified)

	replacement, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	require.NoError(t, replacement.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
	require.NoError(t, replacement.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
	svc.SetTrustRootStore(replacement)

	assert.False(t, appraise().Verified, "a root removed from the active trust-root store still verified")
}

// servedAKAppraisal starts xkmsd with a tenant's ak-root endorsement of a
// fresh AK CA and its reference values stored, and returns the service, the
// AK CA and a call of the served quote appraisal.
func servedAKAppraisal(t *testing.T) (*xkms.XKMSService, *appraisaltest.Authority, func() (*appraisal.AttestationResult, error)) {
	t.Helper()
	cfg := createMinimalConfig(t)
	cfg.CA = testFirstBootCAConfig()
	srv, err := New(cfg)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
	svc := srv.XKMSService()
	require.NotNil(t, svc)
	ctx := context.Background()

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
	appraise := func() (*appraisal.AttestationResult, error) {
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		return svc.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
			Nonce: []byte("n"), PCRs: pcrs, ReferenceValues: "golden",
		})
	}
	return svc, akCA, appraise
}

// newListAuthority returns a list authority of purpose and its key.
func newListAuthority(t *testing.T, purpose truststore.CertPurpose) (truststore.RootListAuthority, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: string(purpose) + " list authority"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return truststore.RootListAuthority{Purpose: purpose, Certificate: cert}, key
}

// A list withdraws a root from its own purpose, and a list of another
// purpose that still carries the root does not cancel the withdrawal: the
// served appraisal refuses a tenant's ak-root the TPM list dropped while
// the image-signer list still carries it (docs/SPEC.md
// trust-root-list-sync: an authority's list replaces one purpose).
func TestServer_AppraisalKeepsAListWithdrawalAnotherPurposeCarries(t *testing.T) {
	svc, akCA, appraise := servedAKAppraisal(t)
	store := svc.TrustRootStore()
	require.NotNil(t, store)
	ctx := context.Background()

	tpm, tpmKey := newListAuthority(t, truststore.PurposeTPMManufacturer)
	images, imageKey := newListAuthority(t, truststore.PurposeImageSigner)
	_, err := store.ApplyRootList(ctx, tpm, signedTrustRootList(t, tpmKey, tpm.Certificate, truststore.PurposeTPMManufacturer, 1, akCA.Certificate))
	require.NoError(t, err)
	_, err = store.ApplyRootList(ctx, images, signedTrustRootList(t, imageKey, images.Certificate, truststore.PurposeImageSigner, 1, akCA.Certificate))
	require.NoError(t, err)
	before, err := appraise()
	require.NoError(t, err)
	require.True(t, before.Verified, "while both lists carry the root: %+v", before)

	other, err := appraisaltest.NewAuthority("Other TPM root")
	require.NoError(t, err)
	tpmPos, err := store.ApplyRootList(ctx, tpm, signedTrustRootList(t, tpmKey, tpm.Certificate, truststore.PurposeTPMManufacturer, 2, other.Certificate))
	require.NoError(t, err)

	after, err := appraise()
	require.NoError(t, err)
	assert.False(t, after.Verified, "an ak-root the TPM list withdrew verified because the image-signer list carries it: %+v", after)
	assert.Contains(t, after.TrustRootLists, tpmPos, "the appraisal reports the TPM list that withdrew the root")
}

// The served appraisal judges a tenant's ak-root by the TPM list alone: an
// image-signer list dropping the root withdraws nothing while the TPM list
// carries it, and an image-signer list carrying a root an operator
// quarantined or removed does not restore it (docs/SPEC.md
// trust-root-list-sync: an authority's list speaks for one purpose).
func TestServer_AppraisalIgnoresAnotherPurposeList(t *testing.T) {
	t.Run("image list drops", func(t *testing.T) {
		svc, akCA, appraise := servedAKAppraisal(t)
		store := svc.TrustRootStore()
		require.NotNil(t, store)
		ctx := context.Background()
		tpm, tpmKey := newListAuthority(t, truststore.PurposeTPMManufacturer)
		images, imageKey := newListAuthority(t, truststore.PurposeImageSigner)
		_, err := store.ApplyRootList(ctx, tpm, signedTrustRootList(t, tpmKey, tpm.Certificate, truststore.PurposeTPMManufacturer, 1, akCA.Certificate))
		require.NoError(t, err)
		_, err = store.ApplyRootList(ctx, images, signedTrustRootList(t, imageKey, images.Certificate, truststore.PurposeImageSigner, 1, akCA.Certificate))
		require.NoError(t, err)
		other, err := appraisaltest.NewAuthority("Other image root")
		require.NoError(t, err)
		_, err = store.ApplyRootList(ctx, images, signedTrustRootList(t, imageKey, images.Certificate, truststore.PurposeImageSigner, 2, other.Certificate))
		require.NoError(t, err)
		result, err := appraise()
		require.NoError(t, err)
		assert.True(t, result.Verified, "the image-signer list's withdrawal refused a root the TPM list grants: %+v", result)
	})
	for _, quarantine := range []bool{true, false} {
		t.Run(map[bool]string{true: "quarantined", false: "removed"}[quarantine], func(t *testing.T) {
			svc, akCA, appraise := servedAKAppraisal(t)
			store := svc.TrustRootStore()
			require.NotNil(t, store)
			ctx := context.Background()
			// The quarantine is held before the image-signer list is
			// applied, as the removal is: the list is applied over a
			// root the operator already withdrew.
			held := truststore.PurposeUserCA
			if quarantine {
				held = truststore.PurposeSynced
			}
			// A list-carried root is never removed by fingerprint, so the
			// operator removes the root before the image-signer list that
			// also carries it is applied.
			require.NoError(t, store.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: held}))
			if !quarantine {
				before, err := appraise()
				require.NoError(t, err)
				require.True(t, before.Verified, "before the withdrawal: %+v", before)
				require.NoError(t, store.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
			}
			images, imageKey := newListAuthority(t, truststore.PurposeImageSigner)
			_, err := store.ApplyRootList(ctx, images, signedTrustRootList(t, imageKey, images.Certificate, truststore.PurposeImageSigner, 1, akCA.Certificate))
			require.NoError(t, err)
			after, err := appraise()
			require.NoError(t, err)
			assert.False(t, after.Verified, "the image-signer list restored a withdrawn ak-root: %+v", after)
		})
	}
}

// An appraiser whose trust-root store is unwired from the service cannot
// tell whether a root was withdrawn: the served appraisal fails with
// ErrStoreUnavailable rather than verify a root a store withdrew.
func TestServer_AppraisalRefusesWhileTheTrustRootStoreIsUnwired(t *testing.T) {
	svc, akCA, appraise := servedAKAppraisal(t)
	ctx := context.Background()
	store := svc.TrustRootStore()
	require.NotNil(t, store)
	require.NoError(t, store.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
	require.NoError(t, store.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
	withdrawn, err := appraise()
	require.NoError(t, err)
	require.False(t, withdrawn.Verified)

	svc.SetTrustRootStore(nil)
	result, err := appraise()
	require.ErrorIs(t, err, appraisal.ErrStoreUnavailable, "an appraisal judged with no trust-root store: %+v", result)
	if result != nil {
		assert.False(t, result.Verified)
	}

	svc.SetTrustRootStore(store)
	again, err := appraise()
	require.NoError(t, err)
	assert.False(t, again.Verified, "the withdrawal holds once the store is wired again")
}
