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

//go:build tpm_simulator

// These tests issue an EK certificate after EK credential activation,
// which runs against the TPM simulator: they build only with it.

package compose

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
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/ekactivationtest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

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
		DAOs:    daotestutil.NewGuardedMemoryDAOFactory(t),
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
		ekactivationtest.Activator
		IssueEKCertificate(ctx context.Context, request *ca.CertificateRequest, ekPubKey crypto.PublicKey, activation string) (*x509.Certificate, error)
	})
	require.True(t, ok, "the composed CA runs EK credential activation and issues EK certificates")
	ekPub, activation := ekactivationtest.Activate(t, issuer, tenant)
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
	}, ekPub, activation)
	require.NoError(t, err)
	return ek
}
