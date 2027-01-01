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
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
)

// The attestation key certificate the CA issues to a virtual TPM is not one a
// host or a container host attests with: only the virtual TPM's own
// appraisal, which reads its host's binding quote, accepts it. A platform
// TPM's certificate for the same key verifies the same evidence.
func TestAKActivation_VirtualAKIsNoHostKey(t *testing.T) {
	ctx := context.Background()
	const goldenName = "golden"
	f := newVTPMAKFixture(t)
	virtual := f.issueAK(t)

	akCA, err := appraisaltest.NewAuthority("platform AK CA")
	require.NoError(t, err)
	platformDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "platform attestation key"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		Policies:     []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
	}, akCA.Certificate, &f.akKey.PublicKey, akCA.Key)
	require.NoError(t, err)
	platform, err := x509.ParseCertificate(platformDER)
	require.NoError(t, err)

	signers, err := appraisaltest.NewAuthority("reference signers")
	require.NoError(t, err)
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	appraiser, err := appraisal.NewAppraiser(store)
	require.NoError(t, err)
	issuing, err := f.ca.CACertificate()
	require.NoError(t, err)
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "issuing-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuing.Raw})},
		{Name: "platform-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()},
		{Name: "signers", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: signers.CertificatePEM()},
	} {
		_, err := appraiser.PutEndorsement(ctx, vtpmTestTenant, &e)
		require.NoError(t, err, e.Name)
	}
	pcrs := appraisaltest.PCRValues(0, 7)
	signerCert, signerKey, err := appraisaltest.SignerUnder(signers)
	require.NoError(t, err)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)
	_, err = appraiser.PutReferenceValues(ctx, vtpmTestTenant, &appraisal.PutReferenceValuesRequest{Name: goldenName, SignedCoRIM: corim})
	require.NoError(t, err)

	nonce := []byte("host-appraiser-nonce")
	bank := tpm2.PCRBank{Algorithm: "SHA256"}
	for index, value := range pcrs {
		bank.PCRs = append(bank.PCRs, tpm2.PCR{ID: int32(index), Value: value})
	}
	host := func(t *testing.T, cert *x509.Certificate) (*appraisal.HostAppraisal, error) {
		t.Helper()
		quote, err := appraisaltest.SignQuote(&appraisaltest.AttestationKey{Certificate: cert, Key: f.akKey}, pcrs, nonce)
		require.NoError(t, err)
		result, err := appraiser.AppraiseHost(ctx, vtpmTestTenant, &appraisal.HostEvidence{
			ReferenceValues: goldenName,
			AKCertificate:   cert,
			Nonce:           nonce,
			Quoted:          quote.Attest,
			Signature:       quote.Signature,
			PCRs:            pcrs,
		})
		require.NoError(t, err)
		return result, appraiser.AppraiseContainer(ctx, vtpmTestTenant, &appraisal.ContainerEvidence{
			Image:           "alpine",
			ReferenceValues: goldenName,
			AKCertificate:   cert,
			Nonce:           nonce,
			Quote:           tpm2.Quote{Quoted: quote.Attest, Signature: quote.Signature},
			Banks:           []tpm2.PCRBank{bank},
		})
	}

	t.Run("platform AK", func(t *testing.T) {
		result, containerErr := host(t, platform)
		assert.True(t, result.Verified, "failures: %+v", result.Failures)
		assert.NoError(t, containerErr)
	})
	t.Run("virtual AK", func(t *testing.T) {
		result, containerErr := host(t, virtual)
		assert.False(t, result.Verified, "a virtual TPM's attestation key passed as its host's")
		require.NotEmpty(t, result.Failures)
		assert.Equal(t, appraisal.AppraisalCheckAKCertificate, result.Failures[0].Check)
		assert.Contains(t, result.Failures[0].Reason, "virtual TPM")

		var refused *appraisal.HostAppraisalError
		require.ErrorAs(t, containerErr, &refused)
		require.NotEmpty(t, refused.Failures)
		assert.Equal(t, appraisal.AppraisalCheckAKCertificate, refused.Failures[0].Check)
	})
}
