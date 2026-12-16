// Copyright (c) 2025 Jeremy Hahn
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

//go:build codec_json

package admin

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tenantCAService returns a tenant-aware admin service with no global CA.
func tenantCAService(t *testing.T) *TenantAwareAdminService {
	t.Helper()
	return mustTenantAwareAdminService(t, nil, nil, newTestQRDB(t), slog.Default(), "1.0.0")
}

func createTenantRoot(t *testing.T, svc *TenantAwareAdminService, tenantID string) *x509.Certificate {
	t.Helper()
	_, err := svc.CreateTenantRootCA(context.Background(), tenantID, CreateTenantRootCARequest{
		CommonName:   tenantID + " Root CA",
		KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	return svc.tenantCAs[tenantID].rootCA
}

func createTenantIntermediate(t *testing.T, svc *TenantAwareAdminService, tenantID, parentType string) (*x509.Certificate, crypto.Signer) {
	t.Helper()
	info, err := svc.CreateTenantIntermediateCA(context.Background(), tenantID, CreateTenantIntermediateCARequest{
		CommonName:   tenantID + " Intermediate CA",
		ParentType:   parentType,
		KeyAlgorithm: "ECDSA",
	})
	require.NoError(t, err)
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	entry := svc.tenantCAs[tenantID].intermediateCAs[info.ID]
	return entry.cert, entry.signer
}

// TestCreateTenantRootCA_ConstrainsURIsToTenantTrustDomain pins that a tenant
// root CA may name a URI only inside the tenant's own trust domain, and that
// its DNS, IP and email names stay unconstrained.
func TestCreateTenantRootCA_ConstrainsURIsToTenantTrustDomain(t *testing.T) {
	svc := tenantCAService(t)
	cert := createTenantRoot(t, svc, "tenant-a")

	assert.True(t, cert.PermittedDNSDomainsCritical, "name constraints extension must be critical (RFC 5280 §4.2.1.10)")
	assert.Equal(t, []string{"tenant-a"}, cert.PermittedURIDomains)
	assert.Equal(t, []string{".tenant-a"}, cert.ExcludedURIDomains)
	assert.Empty(t, cert.PermittedDNSDomains)
	assert.Empty(t, cert.PermittedIPRanges)
	assert.Empty(t, cert.PermittedEmailAddresses)
}

// TestCreateTenantIntermediateCA_ConstrainsURIsToTenantTrustDomain pins the
// same constraint on an intermediate under the tenant root and under the
// shared platform root.
func TestCreateTenantIntermediateCA_ConstrainsURIsToTenantTrustDomain(t *testing.T) {
	cases := []struct {
		name       string
		parentType string
		svc        func(t *testing.T) *TenantAwareAdminService
	}{
		{"tenant parent", "tenant", func(t *testing.T) *TenantAwareAdminService {
			svc := tenantCAService(t)
			createTenantRoot(t, svc, "tenant-a")
			return svc
		}},
		{"global parent", "", func(t *testing.T) *TenantAwareAdminService {
			return mustTenantAwareAdminService(t, createRootOnlyTestCA(t), nil, newTestQRDB(t), slog.Default(), "1.0.0")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := tc.svc(t)
			cert, _ := createTenantIntermediate(t, svc, "tenant-a", tc.parentType)
			assert.True(t, cert.PermittedDNSDomainsCritical, "name constraints extension must be critical (RFC 5280 §4.2.1.10)")
			assert.Equal(t, []string{"tenant-a"}, cert.PermittedURIDomains)
			assert.Equal(t, []string{".tenant-a"}, cert.ExcludedURIDomains)
			assert.Empty(t, cert.PermittedDNSDomains)
			assert.Empty(t, cert.PermittedIPRanges)
			assert.Empty(t, cert.PermittedEmailAddresses)
		})
	}
}

// TestTenantCA_RefusesOtherTenantSPIFFEID pins that a tenant's CA cannot
// issue another trust domain's SPIFFE ID, and still issues its own tenant's
// SVID, which verifies against the tenant's bundle.
func TestTenantCA_RefusesOtherTenantSPIFFEID(t *testing.T) {
	svc := tenantCAService(t)
	root := createTenantRoot(t, svc, "tenant-a")
	intCert, intSigner := createTenantIntermediate(t, svc, "tenant-a", "tenant")
	issuer := &ca.Issuer{Signer: intSigner, Certificate: intCert}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafSpec := func(id string) *ca.CertificateSpec {
		u, err := url.Parse(id)
		require.NoError(t, err)
		return &ca.CertificateSpec{
			Serial:    big.NewInt(time.Now().UnixNano()),
			Subject:   pkix.Name{CommonName: "web"},
			NotBefore: time.Now().Add(-time.Minute),
			NotAfter:  time.Now().Add(time.Hour),
			PublicKey: leafKey.Public(),
			Profile:   ca.NewClientProfile(),
			Request:   &ca.CertificateRequest{},
			URIs:      []*url.URL{u},
		}
	}

	_, err = issuer.Issue(rand.Reader, leafSpec("spiffe://tenant-b/svc/web"))
	require.Error(t, err)
	assert.True(t, errors.Is(err, ca.ErrNameConstraintViolation), "want a name constraint violation, got %v", err)

	leaf, err := issuer.Issue(rand.Reader, leafSpec("spiffe://tenant-a/svc/web"))
	require.NoError(t, err)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intCert)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	require.NoError(t, err)
}

// A URI name constraint on "tenant-a" alone would also permit subdomains such
// as "x.tenant-a", a trust domain the tenant does not own. The tenant CA must
// name only URIs whose host is exactly the tenant ID: pkg/ca refuses to issue
// such a leaf, and crypto/x509 refuses to verify one forged under the CA.
func TestTenantCA_RefusesSubdomainURI(t *testing.T) {
	svc := tenantCAService(t)
	root := createTenantRoot(t, svc, "tenant-a")
	intCert, intSigner := createTenantIntermediate(t, svc, "tenant-a", "tenant")
	issuer := &ca.Issuer{Signer: intSigner, Certificate: intCert}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	leafSpec := func(u *url.URL) *ca.CertificateSpec {
		return &ca.CertificateSpec{
			Serial:    big.NewInt(time.Now().UnixNano()),
			Subject:   pkix.Name{CommonName: "web"},
			NotBefore: time.Now().Add(-time.Minute),
			NotAfter:  time.Now().Add(time.Hour),
			PublicKey: leafKey.Public(),
			Profile:   ca.NewClientProfile(),
			Request:   &ca.CertificateRequest{},
			URIs:      []*url.URL{u},
		}
	}
	sub, err := url.Parse("spiffe://x.tenant-a/w")
	require.NoError(t, err)
	exact, err := url.Parse("spiffe://tenant-a/w")
	require.NoError(t, err)

	_, err = issuer.Issue(rand.Reader, leafSpec(sub))
	require.Error(t, err)
	assert.True(t, errors.Is(err, ca.ErrNameConstraintViolation), "want a name constraint violation, got %v", err)

	roots := x509.NewCertPool()
	roots.AddCert(root)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(intCert)
	opts := x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}

	// Sign the subdomain leaf directly, past pkg/ca's check, so the chain
	// verifier's own enforcement of the CA's constraints is what is tested.
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "web"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		URIs:         []*url.URL{sub},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, intCert, leafKey.Public(), intSigner)
	require.NoError(t, err)
	forged, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	_, err = forged.Verify(opts)
	var invalid x509.CertificateInvalidError
	require.ErrorAs(t, err, &invalid)
	assert.Equal(t, x509.CANotAuthorizedForThisName, invalid.Reason)

	leaf, err := issuer.Issue(rand.Reader, leafSpec(exact))
	require.NoError(t, err)
	_, err = leaf.Verify(opts)
	require.NoError(t, err)
}

// createTenantCA runs one of the two tenant CA creation calls.
type createTenantCA func(svc *TenantAwareAdminService, tenantID string) error

var tenantCACreators = []struct {
	name   string
	create createTenantCA
}{
	{"root", func(svc *TenantAwareAdminService, tenantID string) error {
		_, err := svc.CreateTenantRootCA(context.Background(), tenantID, CreateTenantRootCARequest{
			CommonName: "Root CA", KeyAlgorithm: "ECDSA",
		})
		return err
	}},
	{"intermediate", func(svc *TenantAwareAdminService, tenantID string) error {
		_, err := svc.CreateTenantIntermediateCA(context.Background(), tenantID, CreateTenantIntermediateCARequest{
			CommonName: "Intermediate CA", ParentType: "tenant", KeyAlgorithm: "ECDSA",
		})
		return err
	}},
}

func assertNoTenantCA(t *testing.T, svc *TenantAwareAdminService, tenantID string) {
	t.Helper()
	svc.mu.RLock()
	defer svc.mu.RUnlock()
	assert.NotContains(t, svc.tenantCAs, tenantID, "no tenant CA may be created on a refusal")
}

// TestCreateTenantCA_RefusesNonTrustDomainID pins that tenant CA creation
// refuses a tenant that can never name a SPIFFE trust domain, which a tenant
// created directly in go-qrdb can be.
func TestCreateTenantCA_RefusesNonTrustDomainID(t *testing.T) {
	ids := []struct {
		name string
		id   string
		want error
	}{
		{"uppercase", "Acme", spiffe.ErrTrustDomainCharacters},
		{"space", "a b", spiffe.ErrTrustDomainCharacters},
		{"too long", strings.Repeat("a", 256), spiffe.ErrTrustDomainTooLong},
	}
	for _, c := range tenantCACreators {
		for _, tc := range ids {
			t.Run(c.name+"/"+tc.name, func(t *testing.T) {
				svc := tenantCAService(t)
				err := c.create(svc, tc.id)
				require.Error(t, err)
				assert.True(t, errors.Is(err, caerrors.Malformed), "want an input error, got %v", err)
				assert.True(t, errors.Is(err, tc.want), "want %v reachable, got %v", tc.want, err)
				assert.Contains(t, err.Error(), "tenant_id")
				assertNoTenantCA(t, svc, tc.id)
			})
		}
	}
}

// TestCreateTenantCA_RefusesClusterTrustDomain pins that no tenant CA is
// created for the cluster trust domain once it is set.
func TestCreateTenantCA_RefusesClusterTrustDomain(t *testing.T) {
	// Without a cluster trust domain the equality check is skipped.
	svc := tenantCAService(t)
	createTenantRoot(t, svc, "cluster.example")

	for _, c := range tenantCACreators {
		t.Run(c.name, func(t *testing.T) {
			svc := tenantCAService(t)
			svc.SetClusterTrustDomain("cluster.example")
			err := c.create(svc, "cluster.example")
			require.Error(t, err)
			assert.True(t, errors.Is(err, caerrors.Malformed), "want an input error, got %v", err)
			assert.ErrorIs(t, err, spiffe.ErrTenantIsClusterTrustDomain)
			assert.Contains(t, err.Error(), "tenant_id")
			assertNoTenantCA(t, svc, "cluster.example")
		})
	}
}
