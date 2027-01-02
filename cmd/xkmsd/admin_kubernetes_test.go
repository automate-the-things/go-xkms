// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

//go:build kubernetes

package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	nativeca "github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestFinalizeAdminModule_ServesKubernetesIssuers proves xkmsd's own CA
// issues under a tenant's cluster CA once the admin module is composed, and
// refuses every Kubernetes issuer before.
func TestFinalizeAdminModule_ServesKubernetesIssuers(t *testing.T) {
	const tenant = "tenant-kube"
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	l := startSVIDLifetime(t, svidE2EConfig(t), logger)
	svc := svidAdmin(t, l, logger)
	svc.SetIssuerSignaturePolicy(l.srv.XKMSService().PermitIssuerSignature)
	ctx := svidSystemAdminCtx()
	if _, err := svc.CreateTenant(ctx, admin.CreateTenantRequest{
		ID: tenant, Name: "Kubernetes tenant", AdminUsername: "tenant-admin", AdminKeyFingerprint: testutil.FirstAdminKeyFingerprint(),
	}); err != nil {
		t.Fatalf("CreateTenant: %v", err)
	}
	if _, err := svc.CreateTenantRootCA(ctx, tenant, admin.CreateTenantRootCARequest{CommonName: "Kube Root", KeyAlgorithm: "ECDSA", ValidityYears: 1}); err != nil {
		t.Fatalf("CreateTenantRootCA: %v", err)
	}
	made, err := svc.CreateKubernetesClusterCAs(ctx, tenant, admin.KubernetesClusterCAsRequest{ClusterName: "prod"})
	if err != nil {
		t.Fatalf("CreateKubernetesClusterCAs: %v", err)
	}

	block, _ := pem.Decode([]byte(made.ClusterCA.CertificatePEM))
	if block == nil {
		t.Fatal("the cluster CA has no certificate")
	}
	issuer, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("parse the cluster CA: %v", err)
	}
	signer, err := l.srv.TenantCAKeys().CASigner(ctx, tenant, made.ClusterCA.ID)
	if err != nil {
		t.Fatalf("CASigner: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	subject, err := nativeca.KubernetesClientSubject("alice", []string{"dev"}, tenant)
	if err != nil {
		t.Fatalf("KubernetesClientSubject: %v", err)
	}
	sign := func() (*x509.Certificate, error) {
		return l.as.CA().SignCSR(ctx, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}), &nativeca.SignOptions{
			TenantID: tenant, Signer: signer, IssuerCert: issuer,
			Profile: nativeca.ProfileNameKubernetesClient, RawSubject: subject,
		})
	}

	if _, err := sign(); !errors.Is(err, nativeca.ErrKubernetesIssuer) {
		t.Fatalf("SignCSR before the admin module is composed = %v, want ErrKubernetesIssuer", err)
	}
	if err := finalizeAdminModule(l.srv, l.as, logger); err != nil {
		t.Fatalf("finalizeAdminModule: %v", err)
	}
	cert, err := sign()
	if err != nil {
		t.Fatalf("SignCSR under the cluster CA: %v", err)
	}
	if err := cert.CheckSignatureFrom(issuer); err != nil {
		t.Fatalf("the certificate is not signed by the cluster CA: %v", err)
	}
	if err := svc.DeleteKubernetesClusterCAs(ctx, tenant, "prod"); err != nil {
		t.Fatalf("DeleteKubernetesClusterCAs: %v", err)
	}
	if _, err := sign(); err == nil {
		t.Fatal("a deleted cluster CA still issues")
	}
}
