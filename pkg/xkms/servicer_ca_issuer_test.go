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

package xkms

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSignCSR_IssuerIsTheOneDiscoveryReports: SignCSR signs a tenant's
// CSR only under the issuer algorithm discovery reports for the tenant
// (tenantIssuerKey): a tenant whose own CA issues its certificates gets
// that CA's key from discovery and no certificate from the service-wide
// CA (finding 3 of #3319 round 13).
func TestSignCSR_IssuerIsTheOneDiscoveryReports(t *testing.T) {
	caCert := createSelfSignedCert(t)
	ca := &mockCA{
		signCSRCert: createSelfSignedCert(t),
		cert:        caCert,
		bundlePEM:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
	}
	svc := setupServiceWithCA(t, ca)
	ctx := context.Background()
	tenant := callerTenant(ctx)
	req := &transport.SignCSRRequest{
		CSRPEM:       []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
		Profile:      "server",
		ValidityDays: 365,
	}
	keyOf := func(cert *x509.Certificate) *cryptoagility.Key {
		t.Helper()
		key, err := cryptoagility.KeyFromPublic(cert.PublicKey)
		require.NoError(t, err)
		return key
	}

	// The tenant's issuer is the service-wide CA: both agree and SignCSR signs.
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{tenant: caCert}})
	assert.Equal(t, keyOf(caCert), svc.tenantIssuerKey(ctx, tenant))
	_, err := svc.SignCSR(ctx, req)
	require.NoError(t, err)

	// The tenant has its own CA: discovery names it, so SignCSR, which
	// holds only the service-wide CA, refuses rather than sign under
	// another issuer.
	_, tenantKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	tenantCA := selfSignedCA(t, "Tenant Root", tenantKey)
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{tenant: tenantCA}})
	assert.Equal(t, keyOf(tenantCA), svc.tenantIssuerKey(ctx, tenant))
	_, err = svc.SignCSR(ctx, req)
	require.ErrorIs(t, err, ErrNotConfigured)
	assert.Contains(t, err.Error(), "Tenant Root")

	// A tenant with no resolvable issuer gets no default from discovery
	// and no certificate from SignCSR.
	svc.SetTenantRecords(&issuerRecordsFake{})
	assert.Nil(t, svc.tenantIssuerKey(ctx, tenant))
	_, err = svc.SignCSR(ctx, req)
	require.ErrorIs(t, err, ErrCertNotFound)
}

// newIssuanceService returns the service singleton with a P-256 mock CA
// (an ECDSA-with-SHA-256 issuer) that both issuance verbs can call, over
// an in-memory crypto policy store, and the CA's certificate.
func newIssuanceService(t *testing.T) (*XKMSService, *x509.Certificate) {
	t.Helper()
	caCert := createSelfSignedCert(t)
	svc := setupServiceWithCA(t, &mockCA{
		signCSRCert:  createSelfSignedCert(t),
		cert:         caCert,
		bundlePEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
		issueCertPEM: []byte("cert"),
		issueSerial:  "01",
		initialized:  true,
	})
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	return svc, caCert
}

// issuanceVerbs are the two verbs that issue a certificate under the
// caller's tenant's issuer (refuseOtherIssuer): SignCSR and
// IssueCertificate.
func issuanceVerbs(svc *XKMSService) map[string]func(context.Context) error {
	return map[string]func(context.Context) error{
		"SignCSR": func(ctx context.Context) error {
			_, err := svc.SignCSR(ctx, &transport.SignCSRRequest{
				CSRPEM:       []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
				Profile:      "server",
				ValidityDays: 365,
			})
			return err
		},
		"IssueCertificate": func(ctx context.Context) error {
			_, err := svc.IssueCertificate(ctx, &transport.IssueCertificateRequest{
				CommonName: "unit.example", Profile: "server", ValidityDays: 30,
			})
			return err
		},
	}
}

// retireIssuerSignature is a policy retiring name for the
// certificate-issuer use.
func retireIssuerSignature(name types.SignatureAlgorithmName) *transport.CryptoPolicyDocument {
	return &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
		Use:     string(cryptoagility.UseCertificateIssuerSignature),
		Retired: []transport.CryptoPolicyRetirement{{Name: string(name)}},
	}}}
}

// TestCAIssuance_RecordsThatSelectNoIssuerLeaveTheServiceCA: tenant
// records that select no issuer of their own (xkmsd with ACME disabled:
// the admin service has no tenant records; the system tenant with no
// record) answer ErrNotConfigured, and the service-wide CA signs as
// before: both verbs issue, discovery rates the service CA's key, and an
// operator policy write is not refused for the tenant (finding 1 of #3319
// round 14).
func TestCAIssuance_RecordsThatSelectNoIssuerLeaveTheServiceCA(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	notConfigured := fmt.Errorf("no tenant records: %w", ErrNotConfigured)
	system := context.Background()
	svc.SetTenantRecords(&issuerRecordsFake{errs: map[string]error{
		callerTenant(system): notConfigured, "tenant-a": notConfigured,
	}})
	want, err := cryptoagility.KeyFromPublic(caCert.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, want, svc.tenantIssuerKey(system, callerTenant(system)))
	assert.Equal(t, want, svc.tenantIssuerKey(system, "tenant-a"))
	for name, issue := range issuanceVerbs(svc) {
		assert.NoError(t, issue(system), name)
		assert.NoError(t, issue(tenantCtx("tenant-a")), name)
	}

	svc.SetTenantService(&fakeTenantServicer{listReturn: []qrdbsdk.ServiceTenantInfo{{ID: "tenant-a"}}})
	_, err = setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, retireIssuerSignature(types.SigEd25519))
	assert.NoError(t, err, "a tenant whose records select no issuer is the service CA's, checked as the CA key")
}

// TestCAIssuance_AwaitedTenantRecordsHoldIssuance: while the daemon has
// declared tenant records it has not wired yet (xkmsd serves before
// finalizeAdminModule installs them), neither verb signs with the service
// CA, discovery offers no issuer, and no policy is checked against the
// unknown tenant issuers; wiring the records, or none, ends the wait
// (finding 3 of #3319 round 16).
func TestCAIssuance_AwaitedTenantRecordsHoldIssuance(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	svc.SetTenantService(&fakeTenantServicer{listReturn: []qrdbsdk.ServiceTenantInfo{{ID: "tenant-a"}}})
	svc.AwaitTenantRecords()
	for name, issue := range issuanceVerbs(svc) {
		err := issue(tenantCtx("tenant-a"))
		require.ErrorIs(t, err, ErrTenantRecordsPending, name)
		assert.ErrorIs(t, err, ErrNotConfigured, name)
	}
	assert.Nil(t, svc.tenantIssuerKey(context.Background(), "tenant-a"), "no issuer is known yet")
	_, err := setCryptoPolicy(systemCtx(), svc, transport.CryptoPolicyScopeOperator, 0, retireIssuerSignature(types.SigEd25519))
	assert.ErrorIs(t, err, ErrTenantRecordsPending, "the tenant issuers cannot be checked yet")

	svc.SetTenantRecords(nil)
	want, err := cryptoagility.KeyFromPublic(caCert.PublicKey)
	require.NoError(t, err)
	assert.Equal(t, want, svc.tenantIssuerKey(context.Background(), "tenant-a"))
	for name, issue := range issuanceVerbs(svc) {
		assert.NoError(t, issue(tenantCtx("tenant-a")), name)
	}
}

// TestCAIssuance_BothVerbsIssueOnlyUnderTheTenantsIssuer: IssueCertificate
// applies the issuer check SignCSR does (refuseOtherIssuer): with a P-256
// service-wide CA and an Ed25519 tenant CA neither verb issues for the
// tenant, and with the service CA as the tenant's issuer both do (finding
// 2 of #3319 round 14).
func TestCAIssuance_BothVerbsIssueOnlyUnderTheTenantsIssuer(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	_, tenantKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	ctx := tenantCtx("tenant-a")
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{
		"tenant-a": selfSignedCA(t, "Tenant Root", tenantKey),
	}})
	for name, issue := range issuanceVerbs(svc) {
		err := issue(ctx)
		require.ErrorIs(t, err, ErrNotConfigured, name)
		assert.Contains(t, err.Error(), "Tenant Root", name)
	}

	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{"tenant-a": caCert}})
	for name, issue := range issuanceVerbs(svc) {
		assert.NoError(t, issue(ctx), name)
	}
}

// TestCAIssuance_TenantRetirementOfTheIssuerSignatureRefuses: a tenant
// policy retiring the signature its issuer signs with (ECDSA with SHA-256
// under the P-256 service CA) refuses both verbs for that tenant even
// though the issuer is the service-wide CA, with or without tenant
// records, and discovery reports no issuer default; another tenant still
// gets its certificates (finding 3 of #3319 round 14).
func TestCAIssuance_TenantRetirementOfTheIssuerSignatureRefuses(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	ctx := tenantCtx("tenant-a")
	_, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, retireIssuerSignature(types.SigECDSAWithSHA256))
	require.NoError(t, err)

	check := func(label string) {
		t.Helper()
		for name, issue := range issuanceVerbs(svc) {
			err := issue(ctx)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, label+": "+name)
			assert.NotErrorIs(t, err, ErrNotConfigured, label+": "+name)
			assert.Contains(t, err.Error(), string(cryptoagility.UseCertificateIssuerSignature), label+": "+name)
			assert.NoError(t, issue(tenantCtx("tenant-b")), label+": "+name+": another tenant")
		}
		operator, tenantPolicy, err := svc.CryptoPolicies(ctx)
		require.NoError(t, err)
		issuer := svc.tenantIssuerKey(ctx, "tenant-a")
		require.NotNil(t, issuer, label)
		assert.Empty(t, useDefault(cryptoagility.UseCertificateIssuerSignature, issuerSignatures, operator, tenantPolicy, issuer),
			label+": discovery reports no issuer default")
	}
	check("no tenant records")
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{"tenant-a": caCert, "tenant-b": caCert}})
	check("matching issuer")
}

// TestPermitIssuerSignature_ACMEFinalizationAppliesTheIssuerPolicy: ACME
// finalization, which resolves its own signer, rates the CA it is about
// to sign with under the order tenant's and the operator's policies, as
// SignCSR and IssueCertificate do; a tenant retirement refuses that tenant
// only (finding 2 of #3319
// round 16).
func TestPermitIssuerSignature_ACMEFinalizationAppliesTheIssuerPolicy(t *testing.T) {
	svc, caCert := newIssuanceService(t)
	ctx := context.Background()
	require.NoError(t, svc.PermitIssuerSignature(ctx, "tenant-a", caCert), "no policy retires the issuer")

	_, err := setCryptoPolicy(tenantCtx("tenant-a"), svc, transport.CryptoPolicyScopeTenant, 0, retireIssuerSignature(types.SigECDSAWithSHA256))
	require.NoError(t, err)
	err = svc.PermitIssuerSignature(ctx, "tenant-a", caCert)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	assert.NotErrorIs(t, err, ErrNotConfigured)
	assert.Contains(t, err.Error(), string(cryptoagility.UseCertificateIssuerSignature))
	assert.NoError(t, svc.PermitIssuerSignature(ctx, "tenant-b", caCert), "another tenant")
	assert.NoError(t, svc.PermitIssuerSignature(ctx, "", caCert), "the system tenant")

	assert.ErrorIs(t, svc.PermitIssuerSignature(ctx, "tenant-a", nil), ErrCertNotFound, "no issuer to rate")

	assert.NoError(t, setupServiceWithCA(t, &mockCA{cert: caCert, initialized: true}).PermitIssuerSignature(ctx, "tenant-a", caCert),
		"no policy store: nothing is retired")
}

// TestCAIssuance_FailedPolicyStoreRefusesBothVerbs: a policy store that
// could not be opened (SetCryptoPolicyStoreFailed) is no empty policy:
// both verbs refuse with the store's fault, while a deployment with no
// store at all issues as before (finding 1 of #3319 round 15).
func TestCAIssuance_FailedPolicyStoreRefusesBothVerbs(t *testing.T) {
	svc, _ := newIssuanceService(t)
	ctx := tenantCtx("tenant-a")
	cause := errors.New("policy store unreadable")
	svc.SetCryptoPolicyStoreFailed(cause)
	for name, issue := range issuanceVerbs(svc) {
		err := issue(ctx)
		require.ErrorIs(t, err, cause, name)
	}

	svc.SetCryptoPolicyStore(nil)
	for name, issue := range issuanceVerbs(svc) {
		assert.NoError(t, issue(ctx), name+": no store wired")
	}
}

// TestCAIssuance_IssuerMatchedByCertificateNotKey: a tenant whose issuer
// is another CA certificate over the service CA's own key (another
// subject, so other constraints and chain) gets no certificate from the
// service CA; the very certificate is accepted (finding 4 of #3319 round
// 15).
func TestCAIssuance_IssuerMatchedByCertificateNotKey(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	own := selfSignedCA(t, "Service Root", key)
	other := selfSignedCA(t, "Constrained Intermediate", key)
	svc := setupServiceWithCA(t, &mockCA{
		signCSRCert:  createSelfSignedCert(t),
		cert:         own,
		bundlePEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: own.Raw}),
		issueCertPEM: []byte("cert"),
		issueSerial:  "01",
		initialized:  true,
	})
	ctx := tenantCtx("tenant-a")
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{"tenant-a": other}})
	for name, issue := range issuanceVerbs(svc) {
		err := issue(ctx)
		require.ErrorIs(t, err, ErrNotConfigured, name)
		assert.Contains(t, err.Error(), "Constrained Intermediate", name)
	}
	svc.SetTenantRecords(&issuerRecordsFake{certs: map[string]*x509.Certificate{"tenant-a": own}})
	for name, issue := range issuanceVerbs(svc) {
		assert.NoError(t, issue(ctx), name)
	}
}

// TestCAIssuance_IssuerPolicyAppliesOnlyToUnitCertificates: a tenant that
// retires its issuer's signature for the certificate-issuer use, which
// governs unit and node certificates, loses its server certificates but
// keeps code-signing certificates under the same CA (finding 5 of #3319
// round 15).
func TestCAIssuance_IssuerPolicyAppliesOnlyToUnitCertificates(t *testing.T) {
	svc, _ := newIssuanceService(t)
	ctx := tenantCtx("tenant-a")
	_, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, retireIssuerSignature(types.SigECDSAWithSHA256))
	require.NoError(t, err)
	for name, issue := range issuanceVerbs(svc) {
		require.ErrorIs(t, issue(ctx), cryptoagility.ErrNoAllowedAlgorithm, name+": unit certificate")
	}
	_, err = svc.SignCSR(ctx, &transport.SignCSRRequest{
		CSRPEM:       []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
		Profile:      "code-signing",
		ValidityDays: 365,
	})
	assert.NoError(t, err, "SignCSR code-signing")
	_, err = svc.IssueCertificate(ctx, &transport.IssueCertificateRequest{
		CommonName: "signer.example", Profile: "code-signing", ValidityDays: 30,
	})
	assert.NoError(t, err, "IssueCertificate code-signing")
}

// TestCAIssuance_MalformedStoredPolicyRefuses: a stored tenant policy
// listing the certificate-issuer use twice, an empty rule first and a
// retirement of the issuer's signature second, written past the store's
// validation, neither hides the retirement nor reads as an empty policy:
// CryptoPolicies refuses it, and both verbs refuse to issue (finding 5 of
// #3319 round 16).
func TestCAIssuance_MalformedStoredPolicyRefuses(t *testing.T) {
	svc, _ := newIssuanceService(t)
	daos := testutil.NewMemoryDAOFactory()
	store, err := policystore.New(daos)
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	records, err := dao.New(daos, policystore.DatabaseName, "crypto_policies",
		func() *policystore.Entity { return &policystore.Entity{} },
		qrdbsdk.WithIDGenerator(qrdbsdk.NewCryptoFieldHashGenerator("Name")))
	require.NoError(t, err)
	ctx := tenantCtx("tenant-a")
	saved, err := records.SaveIfAbsent(ctx, &policystore.Entity{Name: "tenant/tenant-a", Record: policystore.Record{
		Revision: 1,
		Policy: cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{
			{Use: cryptoagility.UseCertificateIssuerSignature},
			{Use: cryptoagility.UseCertificateIssuerSignature,
				Retired: []cryptoagility.Retirement{{Name: cryptoagility.Name(types.SigECDSAWithSHA256)}}},
		}},
	}})
	require.NoError(t, err)
	require.True(t, saved)

	_, _, err = svc.CryptoPolicies(ctx)
	require.ErrorIs(t, err, ErrInvalidCryptoPolicy)
	for name, issue := range issuanceVerbs(svc) {
		require.ErrorIs(t, issue(ctx), ErrInvalidCryptoPolicy, name)
		assert.NoError(t, issue(tenantCtx("tenant-b")), name+": another tenant")
	}
}

// profileResolvingCA is a mock CA that resolves profile names as the
// concrete CA's registry does (provider.ProfileUsageCA).
type profileResolvingCA struct {
	*mockCA
	usages map[string][]x509.ExtKeyUsage
}

func (c profileResolvingCA) ProfileExtKeyUsage(name string) ([]x509.ExtKeyUsage, error) {
	usages, ok := c.usages[strings.ToLower(strings.TrimSpace(name))]
	if !ok {
		return nil, fmt.Errorf("profile %q: %w", name, ErrCertNotFound)
	}
	return usages, nil
}

// TestCAIssuance_IssuerPolicyClassifiesTheResolvedProfile: a tenant that
// retires its issuer's signature gets no workload certificate, under the
// built-in x509-svid profile or a TLS profile registered under another
// name, while a code-signing certificate under the same CA is still
// issued (finding 4 of #3319 round 16).
func TestCAIssuance_IssuerPolicyClassifiesTheResolvedProfile(t *testing.T) {
	signCSR := func(svc *XKMSService, ctx context.Context, profile string) error {
		_, err := svc.SignCSR(ctx, &transport.SignCSRRequest{
			CSRPEM:       []byte("-----BEGIN CERTIFICATE REQUEST-----\ntest\n-----END CERTIFICATE REQUEST-----"),
			Profile:      profile,
			ValidityDays: 1,
		})
		return err
	}
	ctx := tenantCtx("tenant-a")

	// A CA known only by its built-in profile names.
	svc, _ := newIssuanceService(t)
	_, err := setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, retireIssuerSignature(types.SigECDSAWithSHA256))
	require.NoError(t, err)
	require.ErrorIs(t, signCSR(svc, ctx, "X509-SVID"), cryptoagility.ErrNoAllowedAlgorithm, "built-in workload profile")

	// A CA that resolves its profiles: the alias is classified by what it issues.
	caCert := createSelfSignedCert(t)
	resolving := profileResolvingCA{
		mockCA: &mockCA{
			signCSRCert:  createSelfSignedCert(t),
			cert:         caCert,
			bundlePEM:    pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}),
			issueCertPEM: []byte("cert"),
			issueSerial:  "01",
			initialized:  true,
		},
		usages: map[string][]x509.ExtKeyUsage{
			"workload":     {x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			"code-signing": {x509.ExtKeyUsageCodeSigning},
		},
	}
	svc = setupServiceWithCA(t, resolving)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
	_, err = setCryptoPolicy(ctx, svc, transport.CryptoPolicyScopeTenant, 0, retireIssuerSignature(types.SigECDSAWithSHA256))
	require.NoError(t, err)
	require.ErrorIs(t, signCSR(svc, ctx, "workload"), cryptoagility.ErrNoAllowedAlgorithm, "a TLS profile registered under another name")
	_, err = svc.IssueCertificate(ctx, &transport.IssueCertificateRequest{
		CommonName: "unit.example", Profile: "workload", ValidityDays: 1,
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "IssueCertificate under the alias")
	require.ErrorIs(t, signCSR(svc, ctx, "unresolvable"), cryptoagility.ErrNoAllowedAlgorithm, "a profile the CA cannot resolve is rated")
	assert.NoError(t, signCSR(svc, ctx, "code-signing"), "code signing is not the certificate-issuer use's")
}
