package ca

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"testing"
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
