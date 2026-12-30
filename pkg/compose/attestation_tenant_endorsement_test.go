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

package compose

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
)

// endorsementRecords is tenant records keeping one TPM endorsement
// intermediate whose status the test changes.
type endorsementRecords struct {
	mu           sync.Mutex
	intermediate *x509.Certificate
	revoked      bool
}

func (r *endorsementRecords) CreateTenantRecord(context.Context, string, string, *transport.TenantSettingsInfo) error {
	return nil
}

func (r *endorsementRecords) TenantRecord(context.Context, string) (*transport.TenantRecord, error) {
	return nil, nil
}

func (r *endorsementRecords) PrepareTenantRelease(context.Context, string) func(context.Context) {
	return func(context.Context) {}
}

func (r *endorsementRecords) DeleteTenantRecord(context.Context, string) error { return nil }

func (r *endorsementRecords) TenantEndorsementIntermediates(context.Context, string) (active, revoked []*x509.Certificate, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.revoked {
		return nil, []*x509.Certificate{r.intermediate}, nil
	}
	return []*x509.Certificate{r.intermediate}, nil, nil
}

func (r *endorsementRecords) revoke() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.revoked = true
}

// The composed appraiser reads the tenant records' TPM endorsement
// intermediates at each appraisal (finding 1 of #3481): an EK under the
// tenant's active intermediate is platform-rooted, and once the record
// revokes that intermediate the same EK has no root class, though the
// tenant endorses the root above it as an ek-root.
func TestBuild_AppraiserAppliesTenantEndorsementRecords(t *testing.T) {
	svc := hostdeps.NewService(t)
	svc.SetAttestationAppraiser(nil)
	root, err := appraisaltest.NewAuthority("Tenant Root CA")
	require.NoError(t, err)
	intermediate, err := appraisaltest.NewIntermediateAuthority(root, "Tenant TPM Endorsement Intermediate")
	require.NoError(t, err)
	records := &endorsementRecords{intermediate: intermediate.Certificate}
	svc.SetTenantRecords(records)

	st, err := Build(context.Background(), Deps{Service: svc, DAOs: daotestutil.NewGuardedMemoryDAOFactory(t)})
	require.NoError(t, err)
	require.NotNil(t, st.AttestationAppraiser, "%v", st.Disabled)

	ctx := context.Background()
	const tenant = "acme"
	_, err = st.AttestationAppraiser.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{
		Name: "tenant-root", Kind: appraisal.EndorsementEKRoot, CertificatePEM: root.CertificatePEM(),
	})
	require.NoError(t, err)
	akCA, err := appraisaltest.NewAuthority("compose ak-root")
	require.NoError(t, err)
	_, err = st.AttestationAppraiser.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{
		Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM(),
	})
	require.NoError(t, err)

	ek := issueEKUnder(t, intermediate)
	ak, err := appraisaltest.IssueAttestationKeyNamingEK(akCA, ek)
	require.NoError(t, err)
	appraise := func() claims.RootClass {
		pcrs := appraisaltest.PCRValues(0, 7)
		quote, err := appraisaltest.SignQuote(ak, pcrs, []byte("n"))
		require.NoError(t, err)
		ekPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ek.Raw})
		ekPEM = append(ekPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: intermediate.Certificate.Raw})...)
		result, err := st.AttestationAppraiser.AppraiseQuote(ctx, tenant, &appraisal.AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(),
			EKCertificatePEM: ekPEM,
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            []byte("n"),
			PCRs:             pcrs,
		})
		require.NoError(t, err)
		return result.RootClass
	}

	assert.Equal(t, claims.RootPlatformRooted, appraise(), "an EK of the tenant's active endorsement intermediate")
	records.revoke()
	assert.Equal(t, claims.RootClass(""), appraise(), "the same EK once the tenant record revokes its intermediate")
}

// issueEKUnder issues an EK certificate for a fresh key under ca.
func issueEKUnder(t *testing.T, ca *appraisaltest.Authority) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "endorsement key"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{evidence.OIDTCGKpEKCertificate},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate, &key.PublicKey, ca.Key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}
