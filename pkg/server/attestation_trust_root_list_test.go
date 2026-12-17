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
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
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
	digest := sha256.Sum256(truststore.RootListPAE(payload))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	require.NoError(t, err)
	signed, err := json.Marshal(truststore.RootListEnvelope{
		PayloadType: truststore.RootListPayloadType, Payload: payload,
		Signatures: []truststore.RootListSignatureItem{{KeyID: truststore.Fingerprint(cert), Sig: sig}},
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

	replacement, err := truststore.NewDAOStore(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	require.NoError(t, replacement.Add(ctx, akCA.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
	require.NoError(t, replacement.Delete(ctx, truststore.Fingerprint(akCA.Certificate)))
	svc.SetTrustRootStore(replacement)

	assert.False(t, appraise().Verified, "a root removed from the active trust-root store still verified")
}
