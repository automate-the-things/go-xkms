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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	acmeentities "github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/stretchr/testify/require"
)

// endorsingCA is a TrustedCA whose only answer is its TPM endorsement
// intermediate, as ca.CA.EndorsementIssuerCertificate gives it.
type endorsingCA struct {
	ca.TrustedCA
	intermediate *x509.Certificate
	err          error
}

func (e endorsingCA) EndorsementIssuerCertificate() (*x509.Certificate, error) {
	return e.intermediate, e.err
}

// platformRootedQuote builds a tenant's endorsements and reference values in
// app and returns a genuine quote by an AK naming an EK the endorsement
// intermediate inter issued.
func platformRootedQuote(t *testing.T, app *appraisal.Appraiser, tenant string, inter *appraisaltest.Authority) *appraisal.AppraiseQuoteRequest {
	t.Helper()
	ctx := context.Background()
	akCA, err := appraisaltest.NewAuthority("AK CA")
	require.NoError(t, err)
	rvCA, err := appraisaltest.NewAuthority("Reference Value CA")
	require.NoError(t, err)
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	require.NoError(t, err)
	pcrs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(pcrs, signerKey, []*x509.Certificate{signerCert})
	require.NoError(t, err)
	_, err = app.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: akCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = app.PutEndorsement(ctx, tenant, &appraisal.PutEndorsementRequest{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()})
	require.NoError(t, err)
	_, err = app.PutReferenceValues(ctx, tenant, &appraisal.PutReferenceValuesRequest{Name: "golden", SignedCoRIM: corim})
	require.NoError(t, err)

	ekDER, err := appraisaltest.EKCertificate(inter, true)
	require.NoError(t, err)
	sum := sha256.Sum256(ekDER)

	// local-keygen-ok: stands in for a TPM-resident attestation key.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano()),
		Subject:         pkix.Name{CommonName: "attestation key naming its EK"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		KeyUsage:        x509.KeyUsageDigitalSignature,
		Policies:        []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
		ExtraExtensions: []pkix.Extension{ekDigestSAN(t, hex.EncodeToString(sum[:]))},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, akCA.Certificate, &key.PublicKey, akCA.Key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	ak := &appraisaltest.AttestationKey{Certificate: cert, Key: key}

	nonce := []byte("endorsement-intermediate-nonce")
	quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
	require.NoError(t, err)
	return &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: ak.CertificatePEM(),
		EKCertificatePEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ekDER}),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		ReferenceValues:  "golden",
	}
}

// ekDigestSAN is a subjectAltName carrying id as a permanentIdentifier
// under the TCG EK-digest assigner (tcg-on-ekPermIdSha256).
func ekDigestSAN(t *testing.T, id string) pkix.Extension {
	t.Helper()
	value, err := asn1.Marshal(struct {
		IdentifierValue string `asn1:"utf8"`
		Assigner        asn1.ObjectIdentifier
	}{id, asn1.ObjectIdentifier{2, 23, 133, 12, 1}})
	require.NoError(t, err)
	explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value})
	require.NoError(t, err)
	typeID, err := asn1.Marshal(asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3})
	require.NoError(t, err)
	otherName, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(typeID, explicit...)})
	require.NoError(t, err)
	names, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: otherName})
	require.NoError(t, err)
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: names}
}

// The composed appraiser knows the CA's TPM endorsement intermediate: an EK
// it issued makes the quote platform-rooted. Without the CA the same quote
// has no root class.
func TestBuildAttestationAppraiser_EndorsementIntermediate(t *testing.T) {
	platform, err := appraisaltest.NewAuthority("Platform Root")
	require.NoError(t, err)
	inter, err := appraisaltest.NewIntermediateAuthority(platform, "Endorsement Intermediate")
	require.NoError(t, err)

	rows := []struct {
		name string
		ca   ca.TrustedCA
		want claims.RootClass
	}{
		{"the CA's endorsement intermediate", endorsingCA{intermediate: inter.Certificate}, claims.RootPlatformRooted},
		{"no CA", nil, ""},
		{"a CA without an endorsement intermediate", endorsingCA{err: ca.ErrEndorsementIssuerNotConfigured}, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			deps := fullDeps(t, hostdeps.NewService(t))
			app, err := BuildAttestationAppraiser(deps.DAOs, nil, nil, row.ca, nil)
			require.NoError(t, err)
			req := platformRootedQuote(t, app, "tenant-a", inter)
			ar, err := app.AppraiseQuote(context.Background(), "tenant-a", req)
			require.NoError(t, err)
			require.True(t, ar.Verified, "%+v", ar.Checks)
			require.Equal(t, row.want, ar.RootClass)
		})
	}
}

// A CA that fails to give its endorsement intermediate for any other
// reason stops the composition.
func TestBuildAttestationAppraiser_EndorsementIntermediateError(t *testing.T) {
	deps := fullDeps(t, hostdeps.NewService(t))
	broken := errors.New("endorsement intermediate unreadable")
	_, err := BuildAttestationAppraiser(deps.DAOs, nil, nil, endorsingCA{err: broken}, nil)
	require.ErrorIs(t, err, broken)
}

// The composed service gives the appraiser its live platform trust-root
// store: an EK under a tenant's ek-root is hardware-rooted while the
// platform store keeps that root, and has no class once the platform store
// holds it in quarantine or has removed it (docs/SPEC.md, platform
// trust-root withdrawal).
func TestBuild_AttestationAppraiserHonoursPlatformRootWithdrawal(t *testing.T) {
	rows := []struct {
		name     string
		withdraw func(t *testing.T, store *truststore.DAOStore, root *x509.Certificate)
		want     claims.RootClass
	}{
		{"kept", func(*testing.T, *truststore.DAOStore, *x509.Certificate) {}, claims.RootHardwareRooted},
		{"quarantined", func(t *testing.T, store *truststore.DAOStore, root *x509.Certificate) {
			_, err := store.SetPurpose(context.Background(), truststore.Fingerprint(root), truststore.PurposeSynced)
			require.NoError(t, err)
		}, ""},
		{"removed", func(t *testing.T, store *truststore.DAOStore, root *x509.Certificate) {
			require.NoError(t, store.Delete(context.Background(), truststore.Fingerprint(root)))
		}, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			ctx := context.Background()
			st, err := Build(ctx, fullDeps(t, hostdeps.NewService(t)))
			require.NoError(t, err)
			require.NotNil(t, st.AttestationAppraiser)
			require.NotNil(t, st.TrustRoots)
			manufacturer, err := appraisaltest.NewAuthority("TPM Manufacturer Root")
			require.NoError(t, err)
			require.NoError(t, st.TrustRoots.Add(ctx, manufacturer.Certificate, &truststore.AddCertificateOptions{Purpose: truststore.PurposeTPMManufacturer}))
			app := st.AttestationAppraiser
			_, err = app.PutEndorsement(ctx, "tenant-a", &appraisal.PutEndorsementRequest{Name: "tpm-manufacturer", Kind: appraisal.EndorsementEKRoot, CertificatePEM: manufacturer.CertificatePEM()})
			require.NoError(t, err)
			req := platformRootedQuote(t, app, "tenant-a", manufacturer)
			row.withdraw(t, st.TrustRoots, manufacturer.Certificate)
			ar, err := app.AppraiseQuote(ctx, "tenant-a", req)
			require.NoError(t, err)
			require.True(t, ar.Verified, "%+v", ar.Checks)
			require.Equal(t, row.want, ar.RootClass)
		})
	}
}

// An EK certificate the tenant's own tpm-endorsement intermediate issued
// (ACME endorse-01) is never hardware-rooted through the composed service,
// even when the tenant registers that intermediate as an ek-root
// endorsement: it is platform-rooted while the intermediate is active and
// gets no class once it is revoked.
func TestBuild_AttestationAppraiserClassesTenantIssuedEKs(t *testing.T) {
	rows := []struct {
		name   string
		status string
		want   claims.RootClass
	}{
		{"active", acmeentities.CAStatusActive, claims.RootPlatformRooted},
		{"revoked", acmeentities.CAStatusRevoked, ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			ctx := context.Background()
			deps := fullDeps(t, hostdeps.NewService(t))
			st, err := Build(ctx, deps)
			require.NoError(t, err)
			require.NotNil(t, st.AttestationAppraiser)
			tenantCA, err := appraisaltest.NewAuthority("Tenant TPM Endorsement")
			require.NoError(t, err)

			tenants, err := acmeobjstore.NewTenantAwareFactory(deps.DAOs)
			require.NoError(t, err)
			tenantDAO, err := tenants.TenantDAO()
			require.NoError(t, err)
			require.NoError(t, tenantDAO.Save(ctx, &acmeentities.Tenant{
				ID:     "tenant-a",
				Status: acmeentities.TenantStatusActive,
				IntermediateCAs: []*acmeentities.TenantIntermediateCA{{
					ID:             "ca-tpm",
					Purpose:        acmeentities.CAPurposeTPMEndorsement,
					Status:         row.status,
					CertificatePEM: string(tenantCA.CertificatePEM()),
				}},
			}))

			app := st.AttestationAppraiser
			_, err = app.PutEndorsement(ctx, "tenant-a", &appraisal.PutEndorsementRequest{Name: "tenant-ek-ca", Kind: appraisal.EndorsementEKRoot, CertificatePEM: tenantCA.CertificatePEM()})
			require.NoError(t, err)
			ar, err := app.AppraiseQuote(ctx, "tenant-a", platformRootedQuote(t, app, "tenant-a", tenantCA))
			require.NoError(t, err)
			require.True(t, ar.Verified, "%+v", ar.Checks)
			require.Equal(t, row.want, ar.RootClass)
		})
	}
}
