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

//go:build kubernetes

package podcertificate

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	certificatesv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/spiffe"
	"github.com/jeremyhahn/go-xkms/pkg/workloadidentity"
)

const testTenant = "acme.example"

func ecKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func stub(t *testing.T, key crypto.Signer, template *x509.CertificateRequest) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, template, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// podRequest is the request a kubelet makes for a Pod of service account web
// in namespace prod, under testTenant's signer name.
func podRequest(t *testing.T, key crypto.Signer) *certificatesv1.PodCertificateRequest {
	t.Helper()
	return &certificatesv1.PodCertificateRequest{
		ObjectMeta: metav1.ObjectMeta{Name: "req-1", Namespace: "prod"},
		Spec: certificatesv1.PodCertificateRequestSpec{
			SignerName:         "acme.example/pod",
			PodName:            "web-0",
			PodUID:             "pod-uid",
			ServiceAccountName: "web",
			ServiceAccountUID:  "sa-uid",
			NodeName:           "node-a",
			NodeUID:            "node-uid",
			StubPKCS10Request:  stub(t, key, &x509.CertificateRequest{}),
		},
	}
}

func refused(t *testing.T, pcr *certificatesv1.PodCertificateRequest, want error) {
	t.Helper()
	got, err := Map(testTenant, pcr)
	if !errors.Is(err, want) {
		t.Errorf("Map err = %v, want %v", err, want)
	}
	if got != nil {
		t.Errorf("Map returned %+v with a refusal", got)
	}
}

func TestMap_SameSPIFFEIDAsNativeService(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	pcr := podRequest(t, key)
	// Names in the stub request must not reach the identity.
	pcr.Spec.StubPKCS10Request = stub(t, key, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "admin"},
		URIs:    []*url.URL{{Scheme: "spiffe", Host: testTenant, Path: "/svc/admin.prod"}},
	})

	got, err := Map(testTenant, pcr)
	if err != nil {
		t.Fatal(err)
	}
	native, err := workloadidentity.ServiceID(testTenant, "web", "prod")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != native {
		t.Errorf("ID = %+v, want the native service's %+v", got.ID, native)
	}
	if want := "spiffe://acme.example/svc/web.prod"; got.ID.String() != want {
		t.Errorf("ID = %s, want %s", got.ID, want)
	}
	if got.PodUID != "pod-uid" || got.NodeName != "node-a" || got.NodeUID != "node-uid" {
		t.Errorf("Pod and node = %q, %q, %q", got.PodUID, got.NodeName, got.NodeUID)
	}
	if !key.Public().(*ecdsa.PublicKey).Equal(got.PublicKey) {
		t.Error("PublicKey is not the request's key")
	}
	if got.MaxLifetime != 24*time.Hour {
		t.Errorf("MaxLifetime without a bound = %s, want the API's default of 24h", got.MaxLifetime)
	}

	bound := int32(5400)
	pcr.Spec.MaxExpirationSeconds = &bound
	if got, err = Map(testTenant, pcr); err != nil {
		t.Fatal(err)
	}
	if got.MaxLifetime != 90*time.Minute {
		t.Errorf("MaxLifetime = %s, want 1h30m", got.MaxLifetime)
	}
}

func TestMap_NameNotADNSLabelRefused(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	// Kubernetes admits a dotted service account name; as a label it would
	// read as another service in another namespace.
	for _, name := range []string{"web.prod", "Web", "-web", "", strings.Repeat("a", 64)} {
		pcr := podRequest(t, key)
		pcr.Spec.ServiceAccountName = name
		refused(t, pcr, workloadidentity.ErrServiceNameInvalid)
	}
	pcr := podRequest(t, key)
	pcr.Namespace = "prod.eu"
	refused(t, pcr, workloadidentity.ErrServiceNameInvalid)
}

func TestMap_ReservedSignerNameUntouched(t *testing.T) {
	pcr := podRequest(t, ecKey(t, elliptic.P256()))
	pcr.Spec.SignerName = "kubernetes.io/kube-apiserver-client-pod"
	refused(t, pcr, ErrNotOurs)

	// Not even for a tenant whose own signer name is a reserved one.
	for _, tenant := range []string{"kubernetes.io", "kubernetes.io.example"} {
		pcr.Spec.SignerName = SignerName(tenant)
		if _, err := Map(tenant, pcr); !errors.Is(err, ErrNotOurs) {
			t.Errorf("Map for tenant %s err = %v, want ErrNotOurs", tenant, err)
		}
	}
}

// Only the start of a signer name is reserved.
func TestMap_ReservedNameFurtherOnServed(t *testing.T) {
	pcr := podRequest(t, ecKey(t, elliptic.P256()))
	for _, tenant := range []string{"my-kubernetes.io", "acme.kubernetes.io.example"} {
		pcr.Spec.SignerName = SignerName(tenant)
		got, err := Map(tenant, pcr)
		if err != nil {
			t.Errorf("Map for tenant %s: %v", tenant, err)
			continue
		}
		if got.ID.TenantID != tenant {
			t.Errorf("TenantID = %s, want %s", got.ID.TenantID, tenant)
		}
	}
}

func TestMap_OtherTenantsSignerNameUntouched(t *testing.T) {
	for _, name := range []string{
		"globex.example/pod",
		"sub.acme.example/pod",
		"acme.example/pod/x",
		"acme.example/other",
		"Acme.example/pod",
		"acme.example",
		"/pod",
		"",
	} {
		pcr := podRequest(t, ecKey(t, elliptic.P256()))
		pcr.Spec.SignerName = name
		// Another signer's request is not judged, so its faults do not show.
		pcr.Spec.StubPKCS10Request = nil
		pcr.Spec.ServiceAccountName = "not.a.label"
		refused(t, pcr, ErrNotOurs)
	}
}

func TestMap_KeyOutsideProfilePolicyRefused(t *testing.T) {
	rsaKey := func(bits int) crypto.Signer {
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	refused(t, podRequest(t, ecKey(t, elliptic.P224())), ca.ErrUnsupportedProfileKey)
	refused(t, podRequest(t, rsaKey(1024)), ca.ErrUnsupportedProfileKey)

	for name, key := range map[string]crypto.Signer{
		"P-256": ecKey(t, elliptic.P256()), "P-384": ecKey(t, elliptic.P384()), "P-521": ecKey(t, elliptic.P521()),
		"RSA-3072": rsaKey(3072), "Ed25519": edKey,
	} {
		if _, err := Map(testTenant, podRequest(t, key)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestMap_StubRequestInvalidRefused(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	pcr := podRequest(t, key)
	pcr.Spec.StubPKCS10Request = nil
	refused(t, pcr, ErrStubRequestInvalid)

	// The last byte is in the signature: the request still parses, and no
	// longer proves possession of its key.
	pcr = podRequest(t, key)
	pcr.Spec.StubPKCS10Request[len(pcr.Spec.StubPKCS10Request)-1] ^= 1
	if _, err := x509.ParseCertificateRequest(pcr.Spec.StubPKCS10Request); err != nil {
		t.Fatal(err)
	}
	refused(t, pcr, ErrStubRequestInvalid)
}

func TestMap_MissingFieldRefused(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	refused(t, nil, ErrFieldMissing)
	for name, clear := range map[string]func(*certificatesv1.PodCertificateRequest){
		"metadata.namespace":     func(p *certificatesv1.PodCertificateRequest) { p.Namespace = "" },
		"spec.podName":           func(p *certificatesv1.PodCertificateRequest) { p.Spec.PodName = "" },
		"spec.podUID":            func(p *certificatesv1.PodCertificateRequest) { p.Spec.PodUID = "" },
		"spec.serviceAccountUID": func(p *certificatesv1.PodCertificateRequest) { p.Spec.ServiceAccountUID = "" },
		"spec.nodeName":          func(p *certificatesv1.PodCertificateRequest) { p.Spec.NodeName = "" },
		"spec.nodeUID":           func(p *certificatesv1.PodCertificateRequest) { p.Spec.NodeUID = "" },
	} {
		pcr := podRequest(t, key)
		clear(pcr)
		_, err := Map(testTenant, pcr)
		if !errors.Is(err, ErrFieldMissing) || !strings.Contains(err.Error(), name) {
			t.Errorf("%s empty: err = %v", name, err)
		}
	}
}

// A tenant that is no trust domain gives no identity, even when the signer
// name matches it.
func TestMap_TenantNotATrustDomainRefused(t *testing.T) {
	pcr := podRequest(t, ecKey(t, elliptic.P256()))
	pcr.Spec.SignerName = "/pod"
	if _, err := Map("", pcr); !errors.Is(err, spiffe.ErrTenantEmpty) {
		t.Errorf("empty tenant err = %v, want ErrTenantEmpty", err)
	}
}
