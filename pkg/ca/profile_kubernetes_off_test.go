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

//go:build !kubernetes

package ca

import (
	"context"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"
)

// TestKubernetesProfiles_OffByDefault proves a build without the kubernetes
// tag carries no Kubernetes profile (docs/kubernetes-pki).
func TestKubernetesProfiles_OffByDefault(t *testing.T) {
	r := NewDefaultProfileRegistry()
	for _, name := range []string{"kubernetes-client", "kubernetes-serving"} {
		if _, err := r.Get(name); err == nil {
			t.Errorf("%s is registered in a build without the kubernetes tag", name)
		}
	}
}

// TestKubernetesCA_IssuesNothingWithoutTheTag proves a build without the
// kubernetes tag, where no profile checks a Kubernetes CA's role, issues
// nothing under a Kubernetes CA.
func TestKubernetesCA_IssuesNothingWithoutTheTag(t *testing.T) {
	c := setupTestCA(t)
	signer, err := c.getSigner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	c.mu.RLock()
	parent := c.getIssuingCertificate()
	c.mu.RUnlock()
	key := newECKey(t, elliptic.P256())
	role, err := x509.ParseOID(oidKubernetesCARole.String() + ".2")
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "front-proxy", OrganizationalUnit: []string{testTenant}},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              parent.NotAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		Policies:              []x509.OID{role},
	}, parent, key.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	issuer, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "admin", Organization: []string{"system:masters"}},
	}, newECKey(t, elliptic.P256()))
	if err != nil {
		t.Fatal(err)
	}
	csr := pemCSR(csrDER)
	_, err = c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Signer: key, IssuerCert: issuer})
	if !errors.Is(err, ErrSigningFailed) {
		t.Fatalf("err = %v, want ErrSigningFailed", err)
	}
}

func pemCSR(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}
