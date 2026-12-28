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

package xkms_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/ca/provider"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity/svidtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// These tests sign with real CAs: they live in the external test package
// because pkg/ca imports pkg/xkms.

// serviceCaller is a context of a caller of tenant.
func serviceCaller(tenant string) context.Context {
	return auth.WithIdentity(context.Background(), &auth.Identity{Subject: "deployer", TenantID: tenant})
}

// serviceRequest asks for the certificate of the service payments of tenant.
func serviceRequest(t *testing.T, tenant string) (*transport.SignCSRRequest, crypto.PublicKey) {
	t.Helper()
	csr, pub := svidtest.CSR(t, pkix.Name{CommonName: "payments"}, nil)
	return &transport.SignCSRRequest{CSRPEM: csr, TenantID: tenant, SPIFFEKind: spiffe.KindService}, pub
}

func TestSignCSR_ServiceIsSignedByTheTenantCA(t *testing.T) {
	a := svidtest.New(t)
	serviceWide, err := a.CA.CACertificate()
	require.NoError(t, err)
	for _, tt := range []struct {
		name, parent string
		chainLen     int
	}{
		{"root", svidtest.ParentNone, 1},
		{"intermediate-of-its-root", svidtest.ParentTenant, 2},
		{"intermediate-of-the-service", svidtest.ParentGlobal, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tenant, issuer := a.TenantWithCA(t, "tenant-"+tt.name, tt.parent)
			req, pub := serviceRequest(t, tenant)

			resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
			require.NoError(t, err)

			certs := svidtest.Certificates(t, resp.CertificatePEM)
			require.Len(t, certs, 1)
			cert := certs[0]
			require.NoError(t, cert.CheckSignatureFrom(issuer), "the tenant's own CA signed it")
			assert.Error(t, cert.CheckSignatureFrom(serviceWide), "the service-wide CA did not")
			assert.True(t, pub.(*ecdsa.PublicKey).Equal(cert.PublicKey))
			assert.Equal(t, cert.SerialNumber.Text(16), resp.SerialNumber)

			chain := svidtest.Certificates(t, resp.ChainPEM)
			require.Len(t, chain, tt.chainLen)
			assert.Equal(t, issuer.Raw, chain[0].Raw, "the chain begins at the tenant's signing CA")
			top := chain[len(chain)-1]
			require.NoError(t, top.CheckSignatureFrom(top), "and ends at its root")
			assert.Equal(t, tt.parent == svidtest.ParentGlobal, top.Equal(serviceWide))
			roots, intermediates := x509.NewCertPool(), x509.NewCertPool()
			roots.AddCert(top)
			for _, c := range chain[:len(chain)-1] {
				intermediates.AddCert(c)
			}
			_, err = cert.Verify(x509.VerifyOptions{
				Roots: roots, Intermediates: intermediates,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			})
			require.NoError(t, err, "the certificate verifies over the chain of the answer")
		})
	}
}

// serviceGrant authorizes only the permission grant names.
type serviceGrant struct {
	grant string
	asked []string
}

func (g *serviceGrant) Authorize(_ context.Context, _ *qrdbtransport.Identity, resource, action string) error {
	g.asked = append(g.asked, resource+":"+action)
	if resource+":"+action == g.grant {
		return nil
	}
	return errors.New("not granted")
}

func (g *serviceGrant) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (g *serviceGrant) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

// The tenant's CA signs only for a caller that holds certs:issue_service.
func TestSignCSR_ServiceIssuedWithPermission(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	permission := string(xkms.PermissionCertsIssueService)
	for _, grant := range []string{permission, "certs:issue"} {
		rbac := &serviceGrant{grant: grant}
		a.Service.SetAuthorizer(auth.NewAuthorizer(rbac))
		req, _ := serviceRequest(t, tenant)
		resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
		assert.Contains(t, rbac.asked, permission)
		if grant == permission {
			require.NoError(t, err)
			assert.NotEmpty(t, resp.CertificatePEM)
			continue
		}
		require.Error(t, err)
		assert.Nil(t, resp)
	}
}

func TestSignCSR_ServiceOfATenantWithoutACARefused(t *testing.T) {
	a := svidtest.New(t)
	tenant := a.Tenant(t, "tenant-a")
	req, _ := serviceRequest(t, tenant)

	resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
	require.ErrorIs(t, err, workloadidentity.ErrSVIDTenantCARequired)
	assert.Nil(t, resp)

	// No tenant record can name a CA either.
	a.Service.SetTenantRecords(nil)
	_, err = a.Service.SignCSR(serviceCaller(tenant), req)
	require.ErrorIs(t, err, workloadidentity.ErrSVIDTenantCARequired)
}

func TestSignCSR_ServiceUnderTheX509SVIDProfile(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	for _, profile := range []string{"", ca.ProfileNameX509SVID} {
		req, _ := serviceRequest(t, tenant)
		req.Profile = profile

		resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
		require.NoError(t, err, "profile %q", profile)
		cert := svidtest.Certificates(t, resp.CertificatePEM)[0]

		require.Len(t, cert.URIs, 1)
		assert.Equal(t, "spiffe://"+tenant+"/svc/payments", cert.URIs[0].String())
		assert.Empty(t, cert.Subject.CommonName)
		assert.Equal(t, []string{tenant}, cert.Subject.OrganizationalUnit)
		assert.Empty(t, cert.DNSNames)
		assert.False(t, cert.IsCA)
	}
}

func TestSignCSR_ServiceLifetime(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	day := int64(24 * time.Hour / time.Second)

	for _, tt := range []struct {
		name    string
		seconds int64
		days    int
		want    time.Duration
		refused error
	}{
		{name: "an hour when left out", want: time.Hour},
		{name: "as asked", seconds: 600, want: 10 * time.Minute},
		{name: "24 hours", seconds: day, want: 24 * time.Hour},
		{name: "a second more", seconds: day + 1, refused: workloadidentity.ErrSVIDLifetimeInvalid},
		{name: "negative", seconds: -1, refused: workloadidentity.ErrSVIDLifetimeInvalid},
		{name: "in days", days: 1, refused: xkms.ErrServiceValidityDays},
		{name: "in days and seconds", days: 1, seconds: 600, refused: xkms.ErrServiceValidityDays},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req, _ := serviceRequest(t, tenant)
			req.ValiditySeconds, req.ValidityDays = tt.seconds, tt.days
			before := time.Now()
			resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
			if tt.refused != nil {
				require.ErrorIs(t, err, tt.refused)
				var validation *xkms.ErrValidation
				require.ErrorAs(t, err, &validation, "a refusal of the request, not a failure")
				assert.Nil(t, resp)
				return
			}
			require.NoError(t, err)
			cert := svidtest.Certificates(t, resp.CertificatePEM)[0]
			assert.WithinDuration(t, before.Add(tt.want), cert.NotAfter, 10*time.Second)
		})
	}
}

// Every other certificate is signed by the service-wide CA, under the profile
// and for the days its request names.
func TestSignCSR_OtherKindsUnchanged(t *testing.T) {
	a := svidtest.New(t)
	serviceWide, err := a.CA.CACertificate()
	require.NoError(t, err)
	tenant := a.Tenant(t, "tenant-a")

	for _, kind := range []string{"", spiffe.KindUser} {
		csr, _ := svidtest.CSR(t, pkix.Name{CommonName: "alice"}, nil)
		req := &transport.SignCSRRequest{
			CSRPEM: csr, TenantID: tenant, SPIFFEKind: kind, Profile: "client", ValidityDays: 30,
		}
		resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
		require.NoError(t, err, "kind %q", kind)
		cert := svidtest.Certificates(t, resp.CertificatePEM)[0]
		require.NoError(t, cert.CheckSignatureFrom(serviceWide), "kind %q", kind)
		assert.Equal(t, "alice", cert.Subject.CommonName)
		assert.WithinDuration(t, time.Now().Add(30*24*time.Hour), cert.NotAfter, time.Hour)

		req.ValiditySeconds = 3600
		_, err = a.Service.SignCSR(serviceCaller(tenant), req)
		require.ErrorIs(t, err, xkms.ErrValiditySecondsNotService, "kind %q", kind)
	}
}

func TestSignCSR_ServiceRequestRefusals(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	foreign, err := url.Parse("spiffe://" + tenant + "/svc/other")
	require.NoError(t, err)

	for _, tt := range []struct {
		name string
		edit func(*transport.SignCSRRequest)
		csr  func(*x509.CertificateRequest)
		want error
	}{
		{name: "another profile", edit: func(r *transport.SignCSRRequest) { r.Profile = "client" }, want: xkms.ErrServiceProfile},
		{name: "a DNS name", csr: func(r *x509.CertificateRequest) { r.DNSNames = []string{"payments.example.com"} }, want: workloadidentity.ErrSVIDCSRName},
		{name: "another service's URI", csr: func(r *x509.CertificateRequest) { r.URIs = []*url.URL{foreign} }, want: workloadidentity.ErrSVIDCSRName},
		{name: "another tenant's unit", csr: func(r *x509.CertificateRequest) { r.Subject.OrganizationalUnit = []string{"tenant-b"} }, want: workloadidentity.ErrSVIDCSRName},
	} {
		t.Run(tt.name, func(t *testing.T) {
			csr, _ := svidtest.CSR(t, pkix.Name{CommonName: "payments"}, tt.csr)
			req := &transport.SignCSRRequest{CSRPEM: csr, TenantID: tenant, SPIFFEKind: spiffe.KindService}
			if tt.edit != nil {
				tt.edit(req)
			}
			resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
			require.ErrorIs(t, err, tt.want)
			var validation *xkms.ErrValidation
			require.ErrorAs(t, err, &validation)
			assert.Nil(t, resp)
		})
	}
}

// A caller of one tenant gets no certificate from the CA of another.
func TestSignCSR_ServiceOfAForeignTenantRefused(t *testing.T) {
	a := svidtest.New(t)
	victim, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	other, _ := a.TenantWithCA(t, "tenant-b", svidtest.ParentTenant)
	req, _ := serviceRequest(t, victim)

	resp, err := a.Service.SignCSR(serviceCaller(other), req)
	require.ErrorIs(t, err, qrdbsdk.ErrTenantMissing)
	assert.Nil(t, resp)
}

func TestSignCSR_ServiceOfAnInactiveTenantRefused(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	req, _ := serviceRequest(t, tenant)

	// The status of the CA record alone refuses too.
	a.Service.SetTenantService(nil)
	a.Service.SetTenantRecords(changedRecords{TenantRecords: a.Tenants, edit: func(r *transport.TenantRecord) {
		r.Status = transport.TenantStatusSuspended
	}})
	_, err := a.Service.SignCSR(serviceCaller(tenant), req)
	require.ErrorIs(t, err, xkms.ErrServiceTenantInactive)

	a.Restore()
	_, err = a.Service.SignCSR(serviceCaller(tenant), req)
	require.NoError(t, err)
	a.Suspend(t, tenant)
	_, err = a.Service.SignCSR(serviceCaller(tenant), req)
	require.ErrorIs(t, err, xkms.ErrServiceTenantInactive)
}

// changedRecords is tenant records whose answer edit changes, that hold no
// record when absent is set, or that fail with err.
type changedRecords struct {
	xkms.TenantRecords
	edit   func(*transport.TenantRecord)
	absent bool
	err    error
}

func (r changedRecords) TenantRecord(ctx context.Context, tenant string) (*transport.TenantRecord, error) {
	if r.err != nil {
		return nil, r.err
	}
	if r.absent {
		return nil, nil
	}
	record, err := r.TenantRecords.TenantRecord(ctx, tenant)
	if err == nil && record != nil && r.edit != nil {
		r.edit(record)
	}
	return record, err
}

// otherKeys is a tenant CA key service that answers with the key of another
// tenant or with what signer and cert return, or fails.
type otherKeys struct {
	kms.TenantCAKeys
	tenant    string
	signer    func() crypto.Signer
	signerErr error
	cert      func() *x509.Certificate
	certErr   error
	// rootErr fails the certificate of the tenant's root CA only.
	rootErr error
}

// unknownKey is a signer whose public key has no X.509 form.
type unknownKey struct{ crypto.Signer }

func (unknownKey) Public() crypto.PublicKey { return struct{}{} }

// issuanceOnlyCA is a CA that signs no service certificates.
type issuanceOnlyCA struct{ provider.CA }

// failingCA is the service-wide CA whose bundle or service signature fails.
type failingCA struct {
	*ca.CA
	bundleErr error
	signErr   error
}

func (c failingCA) CABundle() ([]byte, error) {
	if c.bundleErr != nil {
		return nil, c.bundleErr
	}
	return c.CA.CABundle()
}

func (c failingCA) SignServiceSVID(ctx context.Context, csrPEM []byte, svid provider.ServiceSVID) (*x509.Certificate, error) {
	if c.signErr != nil {
		return nil, c.signErr
	}
	return c.CA.SignServiceSVID(ctx, csrPEM, svid)
}

func (k otherKeys) CASigner(ctx context.Context, tenant, caID string) (crypto.Signer, error) {
	if k.signerErr != nil {
		return nil, k.signerErr
	}
	if k.signer != nil {
		return k.signer(), nil
	}
	if k.tenant != "" {
		tenant = k.tenant
	}
	return k.TenantCAKeys.CASigner(ctx, tenant, caID)
}

func (k otherKeys) CACertificate(ctx context.Context, tenant, caID string) (*x509.Certificate, error) {
	if k.certErr != nil {
		return nil, k.certErr
	}
	if k.rootErr != nil && caID == kms.TenantRootCAID {
		return nil, k.rootErr
	}
	if k.cert != nil {
		return k.cert(), nil
	}
	return k.TenantCAKeys.CACertificate(ctx, tenant, caID)
}

// Whatever keeps the tenant's CA from being read refuses the request: the
// service-wide CA never signs in its place.
func TestSignCSR_ServiceFailsClosed(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentNone)
	other, _ := a.TenantWithCA(t, "tenant-b", svidtest.ParentNone)
	req, _ := serviceRequest(t, tenant)
	broken := errors.New("unavailable")

	for _, tt := range []struct {
		name  string
		setup func()
		want  error
	}{
		{"records awaited", func() { a.Service.AwaitTenantRecords() }, xkms.ErrNotConfigured},
		{"records unreadable", func() { a.Service.SetTenantRecords(changedRecords{err: broken}) }, broken},
		{"records unreadable without a tenant directory", func() {
			a.Service.SetTenantService(nil)
			a.Service.SetTenantRecords(changedRecords{err: broken})
		}, broken},
		{"no record", func() { a.Service.SetTenantRecords(changedRecords{absent: true}) }, workloadidentity.ErrSVIDTenantCARequired},
		{"record of an empty CA entry", func() {
			a.Service.SetTenantRecords(changedRecords{TenantRecords: a.Tenants, edit: func(r *transport.TenantRecord) {
				r.RootCA, r.IntermediateCAs = nil, []*transport.TenantIntCAInfo{nil}
			}})
		}, workloadidentity.ErrSVIDTenantCARequired},
		{"no service-wide CA", func() { a.Service.SetCA(nil) }, xkms.ErrNotConfigured},
		{"a CA that signs no service certificates", func() { a.Service.SetCA(issuanceOnlyCA{a.CA}) }, xkms.ErrNotConfigured},
		{"signature fails", func() { a.Service.SetCA(failingCA{CA: a.CA, signErr: broken}) }, broken},
		{"no key service", func() { a.Service.SetTenantCAKeys(nil) }, xkms.ErrNotConfigured},
		{"key unreadable", func() { a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, signerErr: broken}) }, broken},
		{"certificate unreadable", func() { a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, certErr: broken}) }, broken},
		{"no key", func() {
			a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, signer: func() crypto.Signer { return nil }})
		}, xkms.ErrServiceTenantCAMismatch},
		{"key of an unknown kind", func() {
			a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, signer: func() crypto.Signer { return unknownKey{} }})
		}, xkms.ErrServiceTenantCAMismatch},
		{"no certificate", func() {
			a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, cert: func() *x509.Certificate { return nil }})
		}, xkms.ErrCertNotFound},
		{"key of another CA", func() { a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, tenant: other}) }, xkms.ErrServiceTenantCAMismatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a.Restore()
			a.Service.SetCA(a.CA)
			tt.setup()
			resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, resp)
		})
	}
	a.Restore()
	a.Service.SetCA(a.CA)
	_, err := a.Service.SignCSR(serviceCaller(tenant), req)
	require.NoError(t, err, "the request is otherwise fine")
}

// A chain that cannot be completed refuses the request: no certificate goes
// out with a chain that ends below its root.
func TestSignCSR_ServiceChainUnreadable(t *testing.T) {
	a := svidtest.New(t)
	broken := errors.New("unavailable")
	for _, tt := range []struct {
		name, parent string
		setup        func()
	}{
		{"root of the tenant", svidtest.ParentTenant, func() {
			a.Service.SetTenantCAKeys(otherKeys{TenantCAKeys: a.Keys, rootErr: broken})
		}},
		{"bundle of the service", svidtest.ParentGlobal, func() {
			a.Service.SetCA(failingCA{CA: a.CA, bundleErr: broken})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tenant, _ := a.TenantWithCA(t, "tenant-"+tt.parent, tt.parent)
			req, _ := serviceRequest(t, tenant)
			_, err := a.Service.SignCSR(serviceCaller(tenant), req)
			require.NoError(t, err, "the request is otherwise fine")

			tt.setup()
			resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
			require.ErrorIs(t, err, broken)
			assert.Nil(t, resp)
			a.Restore()
			a.Service.SetCA(a.CA)
		})
	}
}

// The system tenant has no CA of its own, and the trust domain of the
// deployment is no tenant's name.
func TestSignCSR_ServiceOfNoOrdinaryTenantRefused(t *testing.T) {
	a := svidtest.New(t)
	for tenant, want := range map[string]error{
		qrdbsdk.SystemTenantID: workloadidentity.ErrSVIDTenantCARequired,
		svidtest.TrustDomain:   xkms.ErrSPIFFENameInvalid,
	} {
		req, _ := serviceRequest(t, tenant)
		resp, err := a.Service.SignCSR(serviceCaller(tenant), req)
		require.ErrorIs(t, err, want, "tenant %q", tenant)
		assert.Nil(t, resp)
	}
}

// A policy that retires the signature of the tenant's CA refuses its
// certificates, as on every issuing verb.
func TestSignCSR_ServiceIssuerSignatureRetired(t *testing.T) {
	a := svidtest.New(t)
	tenant, _ := a.TenantWithCA(t, "tenant-a", svidtest.ParentTenant)
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	a.Service.SetCryptoPolicyStore(store)
	ctx := serviceCaller(tenant)
	req, _ := serviceRequest(t, tenant)
	_, err = a.Service.SignCSR(ctx, req)
	require.NoError(t, err)

	_, err = a.Service.CryptoPolicySet(ctx, &transport.CryptoPolicySetRequest{
		Scope: transport.CryptoPolicyScopeTenant,
		Policy: &transport.CryptoPolicyDocument{Uses: []transport.CryptoPolicyUse{{
			Use:     string(cryptoagility.UseCertificateIssuerSignature),
			Retired: []transport.CryptoPolicyRetirement{{Name: string(types.SigECDSAWithSHA256)}},
		}}},
	})
	require.NoError(t, err)
	resp, err := a.Service.SignCSR(ctx, req)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	assert.Nil(t, resp)
}
