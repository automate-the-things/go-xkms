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

package ca

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net"
	"net/url"
	"slices"
	"testing"
)

// kubeCSR builds a CSR for key with the given subject and names.
func kubeCSR(t *testing.T, key crypto.Signer, subject pkix.Name, dns []string, ips []net.IP, uris []*url.URL) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     subject,
		DNSNames:    dns,
		IPAddresses: ips,
		URIs:        uris,
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// apiServerUser authenticates cert the way the Kubernetes API server's x509
// request authenticator does (k8s.io/apiserver x509.CommonNameUserConversion
// behind a chain verified for client authentication): user = subject CN,
// groups = every subject O value.
func apiServerUser(t *testing.T, c *CA, cert *x509.Certificate) (string, []string, error) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(c.rootCert)
	inter, err := c.CABundleCertPool()
	if err != nil {
		t.Fatalf("ca bundle: %v", err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", nil, err
	}
	if cert.Subject.CommonName == "" {
		return "", nil, errors.New("no CN")
	}
	return cert.Subject.CommonName, cert.Subject.Organization, nil
}

func kubeClientSubject(t *testing.T, user string, groups []string) []byte {
	t.Helper()
	raw, err := KubernetesClientSubject(user, groups, testTenant)
	if err != nil {
		t.Fatalf("subject: %v", err)
	}
	return raw
}

func TestKubernetesClient_IssuerSubjectAuthenticates(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	groups := []string{"dev", "ops"}
	// The CSR's own CommonName is ignored: the user comes from the issuer.
	cert, err := c.SignCSR(context.Background(), kubeCSR(t, key, pkix.Name{CommonName: "mallory"}, nil, nil, nil), &SignOptions{
		TenantID:   testTenant,
		Profile:    ProfileNameKubernetesClient,
		RawSubject: kubeClientSubject(t, "alice", groups),
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	user, gotGroups, err := apiServerUser(t, c, cert)
	if err != nil {
		t.Fatalf("API server refuses the client certificate: %v", err)
	}
	if user != "alice" || !slices.Equal(gotGroups, groups) {
		t.Errorf("authenticated as %q %v, want alice %v", user, gotGroups, groups)
	}
	if !slices.Equal(cert.Subject.OrganizationalUnit, []string{testTenant}) {
		t.Errorf("OU = %v, want the tenant only", cert.Subject.OrganizationalUnit)
	}
	if len(cert.DNSNames)+len(cert.IPAddresses)+len(cert.URIs)+len(cert.EmailAddresses) != 0 {
		t.Error("kubernetes-client certificate carries a SAN")
	}
	for _, ext := range cert.Extensions {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			t.Error("kubernetes-client certificate carries a SAN extension")
		}
	}
	if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}) || cert.IsCA {
		t.Errorf("EKU = %v IsCA = %v, want clientAuth only, not a CA", cert.ExtKeyUsage, cert.IsCA)
	}
	if cert.NotAfter.Sub(cert.NotBefore) != kubernetesClientDefaultLifetime {
		t.Errorf("lifetime = %v", cert.NotAfter.Sub(cert.NotBefore))
	}
}

func TestKubernetesClient_CSRNamingItsOwnGroupsIsRefused(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	cases := map[string][]byte{
		"groups":  kubeCSR(t, key, pkix.Name{CommonName: "alice", Organization: []string{"system:masters"}}, nil, nil, nil),
		"tenant":  kubeCSR(t, key, pkix.Name{OrganizationalUnit: []string{testTenant}}, nil, nil, nil),
		"dns SAN": kubeCSR(t, key, pkix.Name{}, []string{"alice.example"}, nil, nil),
		"ip SAN":  kubeCSR(t, key, pkix.Name{}, nil, []net.IP{net.ParseIP("192.0.2.1")}, nil),
	}
	for name, csr := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID:   testTenant,
				Profile:    ProfileNameKubernetesClient,
				RawSubject: kubeClientSubject(t, "alice", []string{"dev"}),
			})
			if !errors.Is(err, ErrKubernetesCSRNamesIdentity) {
				t.Fatalf("err = %v, want ErrKubernetesCSRNamesIdentity", err)
			}
		})
	}
}

func TestKubernetesClient_SubjectMustComeWholeFromIssuer(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{CommonName: "alice"}, nil, nil, nil)
	// A CN-only subject names no tenant.
	rawCNOnly, err := asn1.Marshal((&pkix.Name{CommonName: "alice"}).ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]*SignOptions{
		"no options":     nil,
		"subject merged": {TenantID: testTenant, Profile: ProfileNameKubernetesClient, Subject: &Subject{CommonName: "alice", OrganizationalUnit: testTenant}},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if opts == nil {
				opts = &SignOptions{TenantID: testTenant, Profile: ProfileNameKubernetesClient}
			}
			_, err := c.SignCSR(context.Background(), csr, opts)
			if !errors.Is(err, ErrKubernetesSubjectFromIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesSubjectFromIssuer", err)
			}
		})
	}

	// The tenant is the CA's to write: SignCSR stamps the caller's tenant as
	// OU[0] (StampTenant in issueSignedSpec), so a subject without one gets
	// it, and one naming another tenant gets the caller's tenant in its
	// place. The profile's own refusal of a foreign OU[0] is
	// TestKubernetesClient_ApplyRefusesForeignTenant.
	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: rawCNOnly})
	if err != nil {
		t.Fatalf("sign CN-only subject: %v", err)
	}
	if !slices.Equal(cert.Subject.OrganizationalUnit, []string{testTenant}) {
		t.Errorf("OU = %v, want the tenant", cert.Subject.OrganizationalUnit)
	}
	other, err := KubernetesClientSubject("alice", nil, "other-tenant")
	if err != nil {
		t.Fatal(err)
	}
	oc, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: other})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !slices.Equal(oc.Subject.OrganizationalUnit, []string{testTenant}) {
		t.Errorf("OU = %v, want the caller's tenant in place of the one named", oc.Subject.OrganizationalUnit)
	}
}

func TestKubernetesClientSubject_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		user, tenant string
		groups       []string
	}{
		"no user":        {"", testTenant, nil},
		"no tenant":      {"alice", "", nil},
		"empty group":    {"alice", testTenant, []string{""}},
		"repeated group": {"alice", testTenant, []string{"dev", "dev"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := KubernetesClientSubject(tc.user, tc.groups, tc.tenant); !errors.Is(err, ErrKubernetesSubjectFromIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesSubjectFromIssuer", err)
			}
		})
	}
	for _, name := range []string{"system:masters", "system:nodes", "system:node:n1", "system:kube-scheduler", "kubeadm:cluster-admins"} {
		if !IsKubernetesReservedIdentity(name) {
			t.Errorf("%q is not reserved", name)
		}
	}
	for _, name := range []string{"alice", "dev", "masters", "system-masters", "kubeadm", "cluster-admins"} {
		if IsKubernetesReservedIdentity(name) {
			t.Errorf("%q is reserved", name)
		}
	}
}

func TestKubernetesClient_ReservedIdentityNeedsOwnPermission(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, nil, nil, nil)
	cases := map[string]struct {
		user   string
		groups []string
	}{
		"system:masters group":    {"alice", []string{"dev", "system:masters"}},
		"system:nodes group":      {"alice", []string{"system:nodes"}},
		"node user":               {"system:node:n1", []string{"dev"}},
		"controller manager user": {"system:kube-controller-manager", nil},
		"kubeadm cluster admins":  {"alice", []string{"dev", "kubeadm:cluster-admins"}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			raw := kubeClientSubject(t, tc.user, tc.groups)
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: raw,
			})
			if !errors.Is(err, ErrKubernetesReservedIdentity) {
				t.Fatalf("without the permission: err = %v, want ErrKubernetesReservedIdentity", err)
			}
			cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: raw,
				KubernetesReservedIdentity: true,
			})
			if err != nil {
				t.Fatalf("with the permission: %v", err)
			}
			user, groups, err := apiServerUser(t, c, cert)
			if err != nil || user != tc.user || !slices.Equal(groups, tc.groups) {
				t.Fatalf("authenticated as %q %v (%v), want %q %v", user, groups, err, tc.user, tc.groups)
			}
		})
	}
}

func TestKubernetesClient_ApplyRefusesForeignTenant(t *testing.T) {
	key := newECKey(t, elliptic.P256())
	other, err := KubernetesClientSubject("alice", nil, "other-tenant")
	if err != nil {
		t.Fatal(err)
	}
	own := kubeClientSubject(t, "alice", nil)
	cases := map[string]struct {
		raw     []byte
		request *CertificateRequest
	}{
		"foreign OU[0]": {other, &CertificateRequest{TenantID: testTenant}},
		"no tenant":     {own, &CertificateRequest{}},
		"no request":    {own, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			template := &x509.Certificate{RawSubject: tc.raw, PublicKey: key.Public()}
			err := NewKubernetesClientProfile().Apply(template, tc.request)
			if !errors.Is(err, ErrKubernetesTenantMismatch) {
				t.Fatalf("err = %v, want ErrKubernetesTenantMismatch", err)
			}
		})
	}
	template := &x509.Certificate{RawSubject: own, PublicKey: key.Public()}
	if err := NewKubernetesClientProfile().Apply(template, &CertificateRequest{TenantID: testTenant}); err != nil {
		t.Fatalf("own tenant refused: %v", err)
	}
}

func TestKubernetesClient_SubjectAttributesAllowList(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, nil, nil, nil)
	base := pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: testTenant}},
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "alice"}},
	}
	cases := map[string]pkix.RelativeDistinguishedNameSET{
		"serialNumber": {{Type: asn1.ObjectIdentifier{2, 5, 4, 5}, Value: "1"}},
		"locality":     {{Type: asn1.ObjectIdentifier{2, 5, 4, 7}, Value: "x"}},
		"second CN":    {{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: "bob"}},
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			raw, err := asn1.Marshal(append(slices.Clone(base), extra))
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: raw})
			if !errors.Is(err, ErrKubernetesSubjectFromIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesSubjectFromIssuer", err)
			}
		})
	}
}

// TestKubernetesReservedIdentity_NotDecoded checks that the reserved-identity
// permission never arrives from a decoded request: only the issuing code
// sets it.
func TestKubernetesReservedIdentity_NotDecoded(t *testing.T) {
	var opts SignOptions
	if err := json.Unmarshal([]byte(`{"KubernetesReservedIdentity":true,"TenantID":"t1"}`), &opts); err != nil {
		t.Fatal(err)
	}
	if opts.KubernetesReservedIdentity {
		t.Error("SignOptions.KubernetesReservedIdentity was decoded from JSON")
	}
	var request CertificateRequest
	if err := json.Unmarshal([]byte(`{"KubernetesReservedIdentity":true}`), &request); err != nil {
		t.Fatal(err)
	}
	if request.KubernetesReservedIdentity {
		t.Error("CertificateRequest.KubernetesReservedIdentity was decoded from JSON")
	}
}

// TestKubernetesProfiles_RefuseProfileExtensions checks that an
// issuer-supplied extension cannot replace the key usage, extended key usage
// or basic constraints either profile sets.
func TestKubernetesProfiles_RefuseProfileExtensions(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, nil, nil, nil)
	mustMarshal := func(v any) []byte {
		der, err := asn1.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	exts := map[string]pkix.Extension{
		"extended key usage": {Id: oidExtKeyUsageExt, Value: mustMarshal([]asn1.ObjectIdentifier{{1, 3, 6, 1, 5, 5, 7, 3, 3}})},
		"basic constraints":  {Id: oidBasicConstraintsExt, Critical: true, Value: mustMarshal(struct{ IsCA bool }{true})},
		"key usage":          {Id: oidKeyUsageExt, Critical: true, Value: mustMarshal(asn1.BitString{Bytes: []byte{0x06}, BitLength: 7})},
	}
	for name, ext := range exts {
		t.Run("client "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: kubeClientSubject(t, "alice", nil),
				ExtraExtensions: []pkix.Extension{ext},
			})
			if !errors.Is(err, ErrKubernetesProfileExtension) {
				t.Fatalf("err = %v, want ErrKubernetesProfileExtension", err)
			}
		})
		t.Run("serving "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesServing, SANS: &SubjectAlternativeNames{DNS: []string{"node-1"}},
				ExtraExtensions: []pkix.Extension{ext},
			})
			if !errors.Is(err, ErrKubernetesProfileExtension) {
				t.Fatalf("err = %v, want ErrKubernetesProfileExtension", err)
			}
		})
	}
}

func TestKubernetesProfiles_KeyPolicy(t *testing.T) {
	c := setupTestCA(t)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	refused := map[string]crypto.Signer{"ed25519": edKey, "p521": newECKey(t, elliptic.P521()), "rsa1024": smallRSA}
	for name, key := range refused {
		t.Run("client "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), kubeCSR(t, key, pkix.Name{}, nil, nil, nil), &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: kubeClientSubject(t, "alice", nil),
			})
			if !errors.Is(err, ErrUnsupportedProfileKey) {
				t.Fatalf("err = %v, want ErrUnsupportedProfileKey", err)
			}
		})
		t.Run("serving "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), kubeCSR(t, key, pkix.Name{}, nil, nil, nil), &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesServing, SANS: &SubjectAlternativeNames{DNS: []string{"kube-apiserver"}},
			})
			if !errors.Is(err, ErrUnsupportedProfileKey) {
				t.Fatalf("err = %v, want ErrUnsupportedProfileKey", err)
			}
		})
	}
}

func TestKubernetesServing_NamesFromIssuerServerAuth(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{CommonName: "kube-apiserver"}, []string{"evil.example"}, []net.IP{net.ParseIP("203.0.113.9")}, nil)
	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
		TenantID: testTenant,
		Profile:  ProfileNameKubernetesServing,
		Subject:  &Subject{CommonName: "kube-apiserver"},
		SANS:     &SubjectAlternativeNames{DNS: []string{"kubernetes.default.svc"}, IPs: []string{"10.96.0.1"}},
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !slices.Equal(cert.DNSNames, []string{"kubernetes.default.svc"}) || len(cert.IPAddresses) != 1 || !cert.IPAddresses[0].Equal(net.ParseIP("10.96.0.1")) {
		t.Errorf("names = %v %v, want the issuer's only", cert.DNSNames, cert.IPAddresses)
	}
	if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) || cert.IsCA {
		t.Errorf("EKU = %v IsCA = %v, want serverAuth only", cert.ExtKeyUsage, cert.IsCA)
	}
	roots := x509.NewCertPool()
	roots.AddCert(c.rootCert)
	inter, err := c.CABundleCertPool()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "kubernetes.default.svc", Roots: roots, Intermediates: inter}); err != nil {
		t.Errorf("serving certificate does not verify for server auth: %v", err)
	}
}

func TestKubernetesServing_Refusals(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, []string{"node-1"}, nil, nil)
	for name, sans := range map[string]*SubjectAlternativeNames{
		"no names": nil,
		"uri":      {DNS: []string{"node-1"}, URIs: []string{"spiffe://tenant-test/svc/x"}},
		"email":    {DNS: []string{"node-1"}, Email: []string{"a@example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Profile: ProfileNameKubernetesServing, SANS: sans})
			if !errors.Is(err, ErrInvalidSAN) && !errors.Is(err, ErrCallerSANsRequired) {
				t.Fatalf("err = %v, want a SAN refusal", err)
			}
		})
	}
}

func TestKubernetesProfiles_RegisteredUnderTag(t *testing.T) {
	r := NewDefaultProfileRegistry()
	for _, name := range []string{ProfileNameKubernetesClient, ProfileNameKubernetesServing} {
		if _, err := r.Get(name); err != nil {
			t.Errorf("%s not registered under the kubernetes tag: %v", name, err)
		}
	}
}
