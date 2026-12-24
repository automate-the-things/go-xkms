package ca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestTLS_TrustPoolHoldsTheRootOnly proves the TLS trust pool anchors on
// the root alone (#3400): the policy and issuing CAs are not trust
// anchors, and a leaf under them verifies only with its chain, which
// withIssuerChain completes for a leaf-only certificate.
func TestTLS_TrustPoolHoldsTheRootOnly(t *testing.T) {
	f := newPolicyFixture(t)
	c := completePolicyHierarchy(t, f, false)
	ctx := context.Background()

	issued, err := c.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "leaf.example"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"leaf.example"}},
		Valid:    30,
	})
	if err != nil {
		t.Fatalf("issue leaf: %v", err)
	}
	leaf := issued.Certificate
	pool := c.buildCAPool()

	// The leaf alone does not verify: no intermediate is an anchor.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err == nil {
		t.Fatal("leaf verified without its chain: an intermediate is in the trust pool")
	}

	full := c.withIssuerChain(tls.Certificate{Certificate: [][]byte{leaf.Raw}})
	if len(full.Certificate) < 3 {
		t.Fatalf("chain holds %d certificates, want leaf, issuing and policy CA", len(full.Certificate))
	}
	inter := x509.NewCertPool()
	for _, der := range full.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("parse chain: %v", err)
		}
		inter.AddCert(cert)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: pool, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	if err != nil {
		t.Fatalf("leaf with chain does not verify to the root: %v", err)
	}
	for _, ch := range chains {
		if !ch[len(ch)-1].Equal(c.rootCert) {
			t.Fatal("verification ended below the root")
		}
	}

	// A certificate the CA did not issue stays as it was.
	other := tls.Certificate{Certificate: [][]byte{c.rootCert.Raw}}
	if got := c.withIssuerChain(other); len(got.Certificate) != 1 {
		t.Fatal("chain appended to a certificate the issuing CA did not sign")
	}
}

// A certificate holding its leaf and only its immediate issuer under a
// root -> policy CA -> issuing CA hierarchy is completed with the policy CA
// (#3403, #3405), and verifies against the root alone.
func TestTLS_PartialChainIsCompleted(t *testing.T) {
	f := newPolicyFixture(t)
	c := completePolicyHierarchy(t, f, false)
	ctx := context.Background()
	issued, err := c.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "partial.example"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"partial.example"}},
		Valid:    30,
	})
	require.NoError(t, err)
	leaf := issued.Certificate
	partial := tls.Certificate{Certificate: [][]byte{leaf.Raw, c.intermediateCert.Raw}}

	full := c.withIssuerChain(partial)
	require.Len(t, full.Certificate, 3, "leaf, issuing CA and policy CA")
	inter := x509.NewCertPool()
	for _, der := range full.Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		require.NoError(t, err)
		inter.AddCert(cert)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.rootCert)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	require.NoError(t, err)
	require.Len(t, c.withIssuerChain(full).Certificate, 3, "a complete chain is kept as is")

	// A chain whose second certificate is not the CA's issuer is kept.
	wrong := tls.Certificate{Certificate: [][]byte{leaf.Raw, c.rootCert.Raw}}
	require.Len(t, c.withIssuerChain(wrong).Certificate, 2)
}

// An online-root deployment keeps its intermediate as a trust anchor
// (#3403): a peer already deployed that sends only its leaf still verifies.
func TestTLS_OnlineRootPoolKeepsTheIntermediate(t *testing.T) {
	ctx := context.Background()
	stores := newPinnedRootStores(t)
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: stores.keys})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	iface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           DefaultMultiIdentityCAConfigWithIntermediate(),
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		CertStore:        stores.certs,
		UnloggedIssuance: true,
	})
	require.NoError(t, err)
	c, ok := iface.(*CA)
	require.True(t, ok)
	require.NoError(t, c.Init(ctx))
	issued, err := c.IssueCertificate(ctx, &CertificateRequest{
		TenantID: testTenant,
		Subject:  Subject{CommonName: "online.example"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"online.example"}},
		Valid:    30,
	})
	require.NoError(t, err)
	_, err = issued.Certificate.Verify(x509.VerifyOptions{Roots: c.buildCAPool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	require.NoError(t, err, "a leaf-only peer of an online hierarchy verifies")
}
