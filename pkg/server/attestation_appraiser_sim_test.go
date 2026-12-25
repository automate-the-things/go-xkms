//go:build tpm_simulator

// These tests issue an EK certificate after EK credential activation,
// which runs against the TPM simulator: they build only with it.

package server

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/ekactivationtest"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The served appraiser is given the CA's TPM endorsement intermediate, so
// an EK the CA issued classes as platform-rooted; a CA without one gives
// the appraiser none.
func TestServer_AppraiserEndorsementIntermediateIsTheCAs(t *testing.T) {
	t.Run("configured", func(t *testing.T) {
		cfg := createMinimalConfig(t)
		cfg.CA = testFirstBootCAConfig()
		cfg.CA.Identity = append(cfg.CA.Identity, ca.Identity{
			Valid:             1,
			Subject:           ca.Subject{CommonName: "pkg/server test TPM endorsement CA", Organization: "go-xkms", Country: "US"},
			Purpose:           ca.IdentityPurposeTPMEndorsement,
			MaxPathLengthZero: true,
			Keys: []*types.KeyConfig{{
				KeyAlgorithm: types.AlgorithmECDSA,
				ECCConfig:    &types.ECCConfig{Curve: types.CurveP256},
			}},
		})
		srv, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
		// A quote by an AK tied to an EK the CA issued, through the served
		// appraiser: only an appraiser given the CA's intermediate at
		// startup classes it platform-rooted.
		svc := srv.XKMSService()
		require.NotNil(t, svc)
		ctx := context.Background()
		issuer, ok := srv.ca.(interface {
			ekactivationtest.Activator
			IssueEKCertificate(ctx context.Context, request *ca.CertificateRequest, ekPubKey crypto.PublicKey, activation string) (*x509.Certificate, error)
		})
		require.True(t, ok, "the server's CA runs EK credential activation and issues EK certificates")
		ekPub, activation := ekactivationtest.Activate(t, issuer, "system")
		ek, err := issuer.IssueEKCertificate(ctx, &ca.CertificateRequest{
			TenantID:           "system",
			Subject:            ca.Subject{CommonName: "tpm-ek", Organization: "Test Organization"},
			ProdModel:          "model-1",
			ProdSerial:         "serial-1",
			PermanentID:        "perm-1",
			TPMManufacturer:    "id:49424D00",
			TPMModel:           "SW   TPM",
			TPMFirmwareVersion: "8217.4131",
			TPMSpecification:   &ca.TCGTPMSpecification{Family: "2.0", Level: 0, Revision: 138},
		}, ekPub, activation)
		require.NoError(t, err)
		akCA, err := appraisaltest.NewAuthority("served ak-root")
		require.NoError(t, err)
		_, err = svc.PutAttestationEndorsement(ctx, &appraisal.PutEndorsementRequest{
			Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
		})
		require.NoError(t, err)
		ak, err := appraisaltest.IssueAttestationKeyNamingEK(akCA, ek)
		require.NoError(t, err)
		pcrs := appraisaltest.PCRValues(0, 7)
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		result, err := svc.AppraiseAttestationQuote(ctx, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(),
			EKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ek.Raw}),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            []byte("n"),
			PCRs:             pcrs,
		})
		require.NoError(t, err)
		assert.Equal(t, claims.RootPlatformRooted, result.RootClass)
	})
	t.Run("none", func(t *testing.T) {
		cfg := createMinimalConfig(t)
		cfg.CA = testFirstBootCAConfig()
		srv, err := New(cfg)
		require.NoError(t, err)
		t.Cleanup(func() { require.NoError(t, srv.Shutdown()) })
		got, err := srv.endorsementIntermediate()
		require.NoError(t, err)
		assert.Nil(t, got)
	})
}
