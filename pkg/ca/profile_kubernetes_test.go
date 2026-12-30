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
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/certstore"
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

// kubeClusterCA is a tenant's cluster CA: the issuer of the Kubernetes
// profiles, signed by the test CA's issuing key.
type kubeClusterCA struct {
	key  crypto.Signer
	cert *x509.Certificate
}

// kubeCluster issues a cluster CA for tenant under c: a CA allowed to sign
// certificates, its subject naming the tenant as its one OU.
func kubeCluster(t *testing.T, c *CA, tenant string) *kubeClusterCA {
	t.Helper()
	return kubeRoleCA(t, c, tenant, kubernetesRoleCluster)
}

// kubeRoleCA issues, under c, a Kubernetes CA of role for tenant, as
// docs/kubernetes-pki prescribes: the tenant as its one OU, the role as its
// certificate policy, and the tenant recorded in c's store.
func kubeRoleCA(t *testing.T, c *CA, tenant string, role kubernetesCARole) *kubeClusterCA {
	t.Helper()
	return kubeIssuerCert(t, c, kubeRoleCATemplate(tenant, role), tenant)
}

// kubeRoleCATemplate is the certificate template of a Kubernetes CA of role
// for tenant.
func kubeRoleCATemplate(tenant string, role kubernetesCARole) *x509.Certificate {
	return &x509.Certificate{
		Subject:               pkix.Name{CommonName: role.String() + " " + tenant, OrganizationalUnit: []string{tenant}},
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		Policies:              []x509.OID{kubernetesCARolePolicy(role)},
	}
}

// kubeIssuerCert signs template with c's issuing key over a fresh P-256 key.
func kubeIssuerCert(t *testing.T, c *CA, template *x509.Certificate, tenant string) *kubeClusterCA {
	t.Helper()
	signer, err := c.getSigner(context.Background())
	if err != nil {
		t.Fatalf("ca signer: %v", err)
	}
	c.mu.RLock()
	parent := c.getIssuingCertificate()
	c.mu.RUnlock()
	key := newECKey(t, elliptic.P256())
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	template.SerialNumber = serial
	if template.NotAfter.IsZero() {
		template.NotBefore = time.Now().Add(-time.Minute)
		template.NotAfter = parent.NotAfter
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	if err != nil {
		t.Fatalf("issue cluster CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if tenant != "" {
		if err := c.recordCertTenant(context.Background(), serial, tenant); err != nil {
			t.Fatalf("record tenant: %v", err)
		}
	}
	return &kubeClusterCA{key: key, cert: cert}
}

// kubeSelfMadeCA is a Kubernetes CA of role for tenant that the caller made
// itself: well-formed, but it does not chain to the CA.
func kubeSelfMadeCA(t *testing.T, tenant string, role kubernetesCARole) *kubeClusterCA {
	t.Helper()
	key := newECKey(t, elliptic.P256())
	template := kubeRoleCATemplate(tenant, role)
	template.SerialNumber = big.NewInt(7)
	template.NotBefore = time.Now().Add(-time.Minute)
	template.NotAfter = time.Now().Add(time.Hour)
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatalf("self-made CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &kubeClusterCA{key: key, cert: cert}
}

// kubeUnderTenantRoot returns a cluster CA of tenant signed by a tenant root
// that c issued and recorded for tenant, the cluster CA's own serial recorded
// for tenant as well: every check but "issued by this CA" passes.
func kubeUnderTenantRoot(t *testing.T, c *CA, tenant string) *kubeClusterCA {
	t.Helper()
	root := kubeIssuerCert(t, c, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "tenant root " + tenant, OrganizationalUnit: []string{tenant}},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, tenant)
	key := newECKey(t, elliptic.P256())
	template := kubeRoleCATemplate(tenant, kubernetesRoleCluster)
	template.SerialNumber = big.NewInt(0).Add(root.cert.SerialNumber, big.NewInt(1))
	template.NotBefore = time.Now().Add(-time.Minute)
	template.NotAfter = root.cert.NotAfter
	der, err := x509.CreateCertificate(rand.Reader, template, root.cert, key.Public(), root.key)
	if err != nil {
		t.Fatalf("cluster CA under tenant root: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.recordCertTenant(context.Background(), cert.SerialNumber, tenant); err != nil {
		t.Fatalf("record tenant: %v", err)
	}
	return &kubeClusterCA{key: key, cert: cert}
}

// apiServerUser authenticates cert the way the Kubernetes API server's x509
// request authenticator does (k8s.io/apiserver x509.CommonNameUserConversion
// behind a chain verified for client authentication) on a cluster whose
// --client-ca-file names only clusterCA: user = subject CN, groups = every
// subject O value.
func apiServerUser(t *testing.T, clusterCA *x509.Certificate, cert *x509.Certificate) (string, []string, error) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(clusterCA)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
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
	k := kubeCluster(t, c, testTenant)
	key := newECKey(t, elliptic.P256())
	groups := []string{"dev", "ops"}
	// The CSR's own CommonName is ignored: the user comes from the issuer.
	cert, err := c.SignCSR(context.Background(), kubeCSR(t, key, pkix.Name{CommonName: "mallory"}, nil, nil, nil), &SignOptions{
		TenantID: testTenant, Signer: k.key, IssuerCert: k.cert,
		Profile:    ProfileNameKubernetesClient,
		RawSubject: kubeClientSubject(t, "alice", groups),
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	user, gotGroups, err := apiServerUser(t, k.cert, cert)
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

// TestKubernetesClient_RevokeDeleteKeysLeavesStoredNamesake revokes a
// kubernetes-client certificate with DeleteKeys while the certificate store
// holds another certificate under the same common name: the Kubernetes
// certificate was never stored by name, so the revocation succeeds and the
// namesake stays.
func TestKubernetesClient_RevokeDeleteKeysLeavesStoredNamesake(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	namesake := kubeIssuerCert(t, c, &x509.Certificate{Subject: pkix.Name{CommonName: "alice"}}, "")
	if err := c.certStore.StoreCertificate(namesake.cert); err != nil {
		t.Fatalf("store namesake: %v", err)
	}
	cert, err := c.SignCSR(context.Background(), kubeCSR(t, newECKey(t, elliptic.P256()), pkix.Name{}, nil, nil, nil), &SignOptions{
		TenantID: testTenant, Signer: k.key, IssuerCert: k.cert,
		Profile:    ProfileNameKubernetesClient,
		RawSubject: kubeClientSubject(t, "alice", []string{"dev"}),
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := c.RevokeCert(context.Background(), cert, RevokeOptions{DeleteKeys: true}); err != nil {
		t.Fatalf("revoke with DeleteKeys: %v", err)
	}
	stored, err := c.certStore.GetCertificate("alice")
	if err != nil || !stored.Equal(namesake.cert) {
		t.Fatalf("namesake after revoke = %v, %v; want it kept", stored, err)
	}
	if revoked, err := c.IsRevoked(cert.SerialNumber); err != nil || !revoked {
		t.Fatalf("IsRevoked = %v, %v; want revoked", revoked, err)
	}
	// Revoking the namesake itself still deletes it by name.
	if err := c.RevokeCert(context.Background(), namesake.cert, RevokeOptions{DeleteKeys: true}); err != nil {
		t.Fatalf("revoke namesake: %v", err)
	}
	if _, err := c.certStore.GetCertificate("alice"); err == nil {
		t.Fatal("namesake still stored after its own revocation with DeleteKeys")
	}
}

func TestKubernetesClient_CSRNamingItsOwnGroupsIsRefused(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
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
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert,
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
	k := kubeCluster(t, c, testTenant)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{CommonName: "alice"}, nil, nil, nil)
	// A CN-only subject names no tenant.
	rawCNOnly, err := asn1.Marshal((&pkix.Name{CommonName: "alice"}).ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]*SignOptions{
		"no options":     nil,
		"subject merged": {TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, Subject: &Subject{CommonName: "alice", OrganizationalUnit: testTenant}},
	}
	for name, opts := range cases {
		t.Run(name, func(t *testing.T) {
			if opts == nil {
				opts = &SignOptions{TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient}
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
	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: rawCNOnly})
	if err != nil {
		t.Fatalf("sign CN-only subject: %v", err)
	}
	if !slices.Equal(cert.Subject.OrganizationalUnit, []string{testTenant}) {
		t.Errorf("OU = %v, want the tenant", cert.Subject.OrganizationalUnit)
	}
	// Stamping replaces OU[0] only: the groups keep the issuer's order,
	// which is not sorted, and the user stays the CN.
	groups := []string{"zeta", "alpha", "mid"}
	other, err := KubernetesClientSubject("alice", groups, "other-tenant")
	if err != nil {
		t.Fatal(err)
	}
	oc, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: other})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !slices.Equal(oc.Subject.OrganizationalUnit, []string{testTenant}) {
		t.Errorf("OU = %v, want the caller's tenant in place of the one named", oc.Subject.OrganizationalUnit)
	}
	if user, got, err := apiServerUser(t, k.cert, oc); err != nil || user != "alice" || !slices.Equal(got, groups) {
		t.Errorf("after stamping: authenticated as %q %v (%v), want alice %v in order", user, got, err, groups)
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
	k := kubeCluster(t, c, testTenant)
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
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: raw,
			})
			if !errors.Is(err, ErrKubernetesReservedIdentity) {
				t.Fatalf("without the permission: err = %v, want ErrKubernetesReservedIdentity", err)
			}
			cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: raw,
				KubernetesReservedIdentity: true,
			})
			if err != nil {
				t.Fatalf("with the permission: %v", err)
			}
			user, groups, err := apiServerUser(t, k.cert, cert)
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
		"foreign OU[0]": {other, &CertificateRequest{issuingTenant: testTenant}},
		"no tenant":     {own, &CertificateRequest{TenantID: testTenant}},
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
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	template := &x509.Certificate{RawSubject: own, PublicKey: key.Public()}
	if err := NewKubernetesClientProfile().Apply(template, &CertificateRequest{issuingTenant: testTenant, issuingSigner: k.key, issuingCert: k.cert, issuingCA: c}); err != nil {
		t.Fatalf("own tenant refused: %v", err)
	}
}

func TestKubernetesClient_SubjectAttributesAllowList(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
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
			_, err = c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: raw})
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
	k := kubeCluster(t, c, testTenant)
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
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: kubeClientSubject(t, "alice", nil),
				ExtraExtensions: []pkix.Extension{ext},
			})
			if !errors.Is(err, ErrKubernetesProfileExtension) {
				t.Fatalf("err = %v, want ErrKubernetesProfileExtension", err)
			}
		})
		t.Run("serving "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesServing, SANS: &SubjectAlternativeNames{DNS: []string{"node-1"}},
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
	k := kubeCluster(t, c, testTenant)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The RSA-1024 key and its request are the client's, not the server's, so
	// they are made outside FIPS 140-only enforcement, which refuses both.
	// SignCSR runs in the mode of the process.
	var smallRSACSR []byte
	fips140.WithoutEnforcement(func() {
		smallRSA, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		smallRSACSR = kubeCSR(t, smallRSA, pkix.Name{}, nil, nil, nil)
	})
	// Under enforcement the check of the request's own signature refuses the
	// short RSA key before the profile's key policy is asked.
	smallRSAErr := ErrUnsupportedProfileKey
	if fips140.Enforced() {
		smallRSAErr = ErrInvalidCSR
	}
	refused := map[string]struct {
		csr  []byte
		want error
	}{
		"ed25519": {kubeCSR(t, edKey, pkix.Name{}, nil, nil, nil), ErrUnsupportedProfileKey},
		"p521":    {kubeCSR(t, newECKey(t, elliptic.P521()), pkix.Name{}, nil, nil, nil), ErrUnsupportedProfileKey},
		"rsa1024": {smallRSACSR, smallRSAErr},
	}
	for name, tc := range refused {
		t.Run("client "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), tc.csr, &SignOptions{
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient, RawSubject: kubeClientSubject(t, "alice", nil),
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
		t.Run("serving "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), tc.csr, &SignOptions{
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesServing, SANS: &SubjectAlternativeNames{DNS: []string{"kube-apiserver"}},
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestKubernetesProfiles_KeyPolicyAccepts issues under both profiles with
// every key type the key policy accepts and checks the certificate: the
// subject key is the CSR's, key usage is digitalSignature plus
// keyEncipherment for RSA only, the profile's one EKU, and the chain
// verifies to the cluster CA for that EKU.
func TestKubernetesProfiles_KeyPolicyAccepts(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	rsa2048, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	accepted := map[string]struct {
		key   crypto.Signer
		usage x509.KeyUsage
	}{
		"p256":    {newECKey(t, elliptic.P256()), x509.KeyUsageDigitalSignature},
		"p384":    {newECKey(t, elliptic.P384()), x509.KeyUsageDigitalSignature},
		"rsa2048": {rsa2048, x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment},
	}
	roots := x509.NewCertPool()
	roots.AddCert(k.cert)
	for name, tc := range accepted {
		profiles := map[string]struct {
			opts *SignOptions
			eku  x509.ExtKeyUsage
		}{
			"client": {&SignOptions{
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesClient,
				RawSubject: kubeClientSubject(t, "alice", []string{"dev"}),
			}, x509.ExtKeyUsageClientAuth},
			"serving": {&SignOptions{
				TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesServing,
				SANS: &SubjectAlternativeNames{DNS: []string{"kubernetes.default.svc"}},
			}, x509.ExtKeyUsageServerAuth},
		}
		for profile, p := range profiles {
			t.Run(profile+" "+name, func(t *testing.T) {
				cert, err := c.SignCSR(context.Background(), kubeCSR(t, tc.key, pkix.Name{}, nil, nil, nil), p.opts)
				if err != nil {
					t.Fatalf("sign: %v", err)
				}
				subjectKey, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
				if !ok || !subjectKey.Equal(tc.key.Public()) {
					t.Fatalf("certified key %T is not the CSR's key", cert.PublicKey)
				}
				if cert.KeyUsage != tc.usage {
					t.Errorf("KeyUsage = %b, want %b", cert.KeyUsage, tc.usage)
				}
				if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{p.eku}) || cert.IsCA {
					t.Errorf("EKU = %v IsCA = %v, want %v only", cert.ExtKeyUsage, cert.IsCA, p.eku)
				}
				opts := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{p.eku}}
				if p.eku == x509.ExtKeyUsageServerAuth {
					opts.DNSName = "kubernetes.default.svc"
				}
				if _, err := cert.Verify(opts); err != nil {
					t.Errorf("certificate does not verify to the cluster CA for %v: %v", p.eku, err)
				}
			})
		}
	}
}

func TestKubernetesServing_NamesFromIssuerServerAuth(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{CommonName: "kube-apiserver"}, []string{"evil.example"}, []net.IP{net.ParseIP("203.0.113.9")}, nil)
	cert, err := c.SignCSR(context.Background(), csr, &SignOptions{
		TenantID: testTenant, Signer: k.key, IssuerCert: k.cert,
		Profile: ProfileNameKubernetesServing,
		Subject: &Subject{CommonName: "kube-apiserver"},
		SANS:    &SubjectAlternativeNames{DNS: []string{"kubernetes.default.svc"}, IPs: []string{"10.96.0.1"}},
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
	// A client of the cluster trusts only the cluster's serving CA.
	roots := x509.NewCertPool()
	roots.AddCert(k.cert)
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: "kubernetes.default.svc", Roots: roots}); err != nil {
		t.Errorf("serving certificate does not verify for server auth: %v", err)
	}
}

func TestKubernetesServing_Refusals(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, []string{"node-1"}, nil, nil)
	for name, sans := range map[string]*SubjectAlternativeNames{
		"no names": nil,
		"uri":      {DNS: []string{"node-1"}, URIs: []string{"spiffe://tenant-test/svc/x"}},
		"email":    {DNS: []string{"node-1"}, Email: []string{"a@example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{TenantID: testTenant, Signer: k.key, IssuerCert: k.cert, Profile: ProfileNameKubernetesServing, SANS: sans})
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

// TestKubernetesProfiles_IssuerMustBeTenantClusterCA checks that both
// profiles issue only under a cluster CA of the issuing tenant: never the
// CA's own key, another tenant's cluster CA, a certificate that is not a
// CA, an issuer naming no tenant or an issuer whose key is not the signer's.
func TestKubernetesProfiles_IssuerMustBeTenantClusterCA(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	other := kubeCluster(t, c, "other-tenant")
	notCA := kubeIssuerCert(t, c, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "leaf", OrganizationalUnit: []string{testTenant}},
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		Policies:              []x509.OID{kubernetesCARolePolicy(kubernetesRoleCluster)},
	}, testTenant)
	noTenant := kubeIssuerCert(t, c, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "cluster"},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		Policies:              []x509.OID{kubernetesCARolePolicy(kubernetesRoleCluster)},
	}, testTenant)
	// Issued by the CA with the tenant's OU, but recorded for no tenant (as
	// IssueSubordinateCA records) or for another one.
	noRecord := kubeIssuerCert(t, c, kubeRoleCATemplate(testTenant, kubernetesRoleCluster), "")
	otherRecord := kubeIssuerCert(t, c, kubeRoleCATemplate(testTenant, kubernetesRoleCluster), "other-tenant")
	selfMade := kubeSelfMadeCA(t, testTenant, kubernetesRoleCluster)
	// A cluster CA under the tenant's own root, which this CA issued and
	// recorded for the tenant: only a CA this CA issued and recorded for the
	// tenant signs, so a grandchild is refused even when its serial is
	// recorded for the tenant too (docs/kubernetes-pki, Trust boundaries).
	underTenantRoot := kubeUnderTenantRoot(t, c, testTenant)
	revoked := kubeCluster(t, c, testTenant)
	if err := c.Revoke(context.Background(), revoked.cert.SerialNumber, 1); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	expiredTemplate := kubeRoleCATemplate(testTenant, kubernetesRoleCluster)
	expiredTemplate.NotBefore = time.Now().Add(-2 * time.Hour)
	expiredTemplate.NotAfter = time.Now().Add(-time.Hour)
	expired := kubeIssuerCert(t, c, expiredTemplate, testTenant)
	noRoleTemplate := kubeRoleCATemplate(testTenant, kubernetesRoleCluster)
	noRoleTemplate.Policies = nil
	noRole := kubeIssuerCert(t, c, noRoleTemplate, testTenant)
	twoRolesTemplate := kubeRoleCATemplate(testTenant, kubernetesRoleCluster)
	twoRolesTemplate.Policies = append(twoRolesTemplate.Policies, kubernetesCARolePolicy(kubernetesRoleServing))
	twoRoles := kubeIssuerCert(t, c, twoRolesTemplate, testTenant)
	unknownRole := kubeIssuerCert(t, c, &x509.Certificate{
		Subject:               pkix.Name{CommonName: "cluster", OrganizationalUnit: []string{testTenant}},
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
		Policies:              []x509.OID{kubernetesCARolePolicy(9)},
	}, testTenant)
	c.mu.RLock()
	caCert := c.getIssuingCertificate()
	c.mu.RUnlock()
	caSigner, err := c.getSigner(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, nil, nil, nil)
	issuers := map[string]struct {
		signer crypto.Signer
		cert   *x509.Certificate
	}{
		"CA's own key":                       {nil, nil},
		"cluster certificate, CA's own key":  {nil, k.cert},
		"another tenant's cluster CA":        {other.key, other.cert},
		"not a CA":                           {notCA.key, notCA.cert},
		"issuer names no tenant":             {noTenant.key, noTenant.cert},
		"signer is not the issuer's key":     {newECKey(t, elliptic.P256()), k.cert},
		"CA's own key and certificate":       {caSigner, caCert},
		"no tenant record":                   {noRecord.key, noRecord.cert},
		"recorded for another tenant":        {otherRecord.key, otherRecord.cert},
		"self-made, not chaining to the CA":  {selfMade.key, selfMade.cert},
		"cluster CA under the tenant's root": {underTenantRoot.key, underTenantRoot.cert},
		"revoked":                            {revoked.key, revoked.cert},
		"expired":                            {expired.key, expired.cert},
		"no role":                            {noRole.key, noRole.cert},
		"two roles":                          {twoRoles.key, twoRoles.cert},
		"unknown role":                       {unknownRole.key, unknownRole.cert},
	}
	for name, issuer := range issuers {
		t.Run("client "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesClient, RawSubject: kubeClientSubject(t, "alice", []string{"dev"}),
				Signer: issuer.signer, IssuerCert: issuer.cert,
			})
			if !errors.Is(err, ErrKubernetesIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesIssuer", err)
			}
		})
		t.Run("serving "+name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Profile: ProfileNameKubernetesServing, SANS: &SubjectAlternativeNames{DNS: []string{"kube-apiserver"}},
				Signer: issuer.signer, IssuerCert: issuer.cert,
			})
			if !errors.Is(err, ErrKubernetesIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesIssuer", err)
			}
		})
	}
	for name, request := range map[string]*CertificateRequest{
		"no request": nil,
		"no tenant":  {Signer: k.key, IssuerCert: k.cert},
	} {
		t.Run("serving "+name, func(t *testing.T) {
			err := NewKubernetesServingProfile().Apply(&x509.Certificate{PublicKey: key.Public()}, request)
			if !errors.Is(err, ErrKubernetesIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesIssuer", err)
			}
		})
	}
}

// TestKubernetesClient_OtherTenantsClusterRefusesCertificate checks the
// isolation the cluster CA gives: a certificate another tenant's cluster CA
// issued, for any user and group, does not authenticate to this tenant's
// cluster, which trusts only its own cluster CA.
func TestKubernetesClient_OtherTenantsClusterRefusesCertificate(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	other := kubeCluster(t, c, "other-tenant")
	raw, err := KubernetesClientSubject("alice", []string{"oidc:platform-admins"}, "other-tenant")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := c.SignCSR(context.Background(), kubeCSR(t, newECKey(t, elliptic.P256()), pkix.Name{}, nil, nil, nil), &SignOptions{
		TenantID: "other-tenant", Profile: ProfileNameKubernetesClient, RawSubject: raw,
		Signer: other.key, IssuerCert: other.cert,
	})
	if err != nil {
		t.Fatalf("sign under the other tenant's cluster CA: %v", err)
	}
	if _, _, err := apiServerUser(t, other.cert, cert); err != nil {
		t.Fatalf("the other tenant's own cluster refuses its certificate: %v", err)
	}
	if user, groups, err := apiServerUser(t, k.cert, cert); err == nil {
		t.Fatalf("this tenant's cluster authenticated another tenant's certificate as %q %v", user, groups)
	}
}

// TestKubernetesProfiles_RoleProfileReservedTenant is the one table over
// the issuing CA's role x profile x reserved identity x tenant
// (docs/kubernetes-pki, "Kubernetes CA roles"). Every row is a cell of
// role x profile x identity x permission under an issuer of the caller's
// tenant: an allowed cell issues, a refused cell returns its named error.
// Each row then runs under every issuer that is not the caller's tenant's
// Kubernetes CA of that role (another tenant's, one recorded for another
// tenant, one the caller made itself), and every one is refused with
// ErrKubernetesIssuer whatever the cell.
func TestKubernetesProfiles_RoleProfileReservedTenant(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, nil, nil, nil)
	roles := []kubernetesCARole{kubernetesRoleCluster, kubernetesRoleFrontProxy, kubernetesRoleServing}
	type issuer struct {
		name string
		ca   *kubeClusterCA
	}
	own := map[kubernetesCARole]*kubeClusterCA{}
	foreign := map[kubernetesCARole][]issuer{}
	for _, role := range roles {
		own[role] = kubeRoleCA(t, c, testTenant, role)
		foreign[role] = []issuer{
			{"another tenant's CA", kubeRoleCA(t, c, "other-tenant", role)},
			{"tenant's OU, recorded for another tenant", kubeIssuerCert(t, c, kubeRoleCATemplate(testTenant, role), "other-tenant")},
			{"self-made, not chaining to the CA", kubeSelfMadeCA(t, testTenant, role)},
		}
	}
	const (
		client  = ProfileNameKubernetesClient
		serving = ProfileNameKubernetesServing
	)
	var (
		plain   = []string{"dev", "ops"}
		masters = []string{"dev", "system:masters"}
		kubeadm = []string{"kubeadm:cluster-admins"}
		cluster = kubernetesRoleCluster
		proxy   = kubernetesRoleFrontProxy
		serve   = kubernetesRoleServing
	)
	rows := []struct {
		role       kubernetesCARole
		profile    string
		user       string
		groups     []string
		permission bool
		want       error
	}{
		// cluster CA: clients, reserved identities with the permission, serving.
		{cluster, client, "alice", plain, false, nil},
		{cluster, client, "alice", plain, true, nil},
		{cluster, client, "alice", masters, false, ErrKubernetesReservedIdentity},
		{cluster, client, "alice", masters, true, nil},
		{cluster, client, "alice", kubeadm, false, ErrKubernetesReservedIdentity},
		{cluster, client, "alice", kubeadm, true, nil},
		{cluster, client, "system:kube-scheduler", nil, false, ErrKubernetesReservedIdentity},
		{cluster, client, "system:kube-scheduler", nil, true, nil},
		{cluster, serving, "", nil, false, nil},
		{cluster, serving, "", nil, true, nil},
		// front-proxy CA: every client needs the permission; never serving.
		{proxy, client, "front-proxy-client", nil, false, ErrKubernetesReservedIdentity},
		{proxy, client, "front-proxy-client", nil, true, nil},
		{proxy, client, "alice", plain, false, ErrKubernetesReservedIdentity},
		{proxy, client, "alice", plain, true, nil},
		{proxy, client, "alice", masters, false, ErrKubernetesReservedIdentity},
		{proxy, client, "alice", masters, true, nil},
		{proxy, client, "alice", kubeadm, false, ErrKubernetesReservedIdentity},
		{proxy, client, "alice", kubeadm, true, nil},
		{proxy, serving, "", nil, false, ErrKubernetesIssuer},
		{proxy, serving, "", nil, true, ErrKubernetesIssuer},
		// serving CA: serving only, never a client.
		{serve, client, "alice", plain, false, ErrKubernetesIssuer},
		{serve, client, "alice", plain, true, ErrKubernetesIssuer},
		{serve, client, "alice", masters, false, ErrKubernetesIssuer},
		{serve, client, "alice", masters, true, ErrKubernetesIssuer},
		{serve, client, "alice", kubeadm, false, ErrKubernetesIssuer},
		{serve, client, "alice", kubeadm, true, ErrKubernetesIssuer},
		{serve, serving, "", nil, false, nil},
		{serve, serving, "", nil, true, nil},
	}
	sign := func(ca *kubeClusterCA, profile, user string, groups []string, permission bool) (*x509.Certificate, error) {
		opts := &SignOptions{
			TenantID: testTenant, Signer: ca.key, IssuerCert: ca.cert, Profile: profile,
			KubernetesReservedIdentity: permission,
		}
		if profile == client {
			opts.RawSubject = kubeClientSubject(t, user, groups)
		} else {
			opts.SANS = &SubjectAlternativeNames{DNS: []string{"kube-apiserver"}}
		}
		return c.SignCSR(context.Background(), csr, opts)
	}
	for _, row := range rows {
		name := fmt.Sprintf("%s CA/%s/%s %v/permission=%t", row.role, row.profile, row.user, row.groups, row.permission)
		t.Run(name, func(t *testing.T) {
			ca := own[row.role]
			cert, err := sign(ca, row.profile, row.user, row.groups, row.permission)
			if row.want != nil {
				if !errors.Is(err, row.want) {
					t.Fatalf("err = %v, want %v", err, row.want)
				}
			} else {
				if err != nil {
					t.Fatalf("refused: %v", err)
				}
				if row.profile == client {
					user, groups, err := apiServerUser(t, ca.cert, cert)
					if err != nil || user != row.user || !slices.Equal(groups, row.groups) {
						t.Fatalf("authenticated as %q %v (%v), want %q %v", user, groups, err, row.user, row.groups)
					}
				} else if !slices.Equal(cert.ExtKeyUsage, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}) {
					t.Fatalf("EKU = %v, want serverAuth only", cert.ExtKeyUsage)
				}
			}
			for _, f := range foreign[row.role] {
				if _, err := sign(f.ca, row.profile, row.user, row.groups, row.permission); !errors.Is(err, ErrKubernetesIssuer) {
					t.Errorf("under %s: err = %v, want ErrKubernetesIssuer", f.name, err)
				}
			}
		})
	}
}

// TestKubernetesClient_ReservedLifetime: a client certificate that names a
// reserved identity, or that a front-proxy CA issues, lives at most a day,
// because the API server checks no revocation of client certificates; an
// ordinary client keeps the profile's 30-day maximum.
func TestKubernetesClient_ReservedLifetime(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{}, nil, nil, nil)
	cluster := kubeRoleCA(t, c, testTenant, kubernetesRoleCluster)
	proxy := kubeRoleCA(t, c, testTenant, kubernetesRoleFrontProxy)
	cases := map[string]struct {
		ca     *kubeClusterCA
		groups []string
		want   error
	}{
		"system:masters under the cluster CA": {cluster, []string{"system:masters"}, ErrValidityExceedsProfile},
		"front-proxy client":                  {proxy, nil, ErrValidityExceedsProfile},
		"ordinary client":                     {cluster, []string{"dev"}, nil},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Signer: tc.ca.key, IssuerCert: tc.ca.cert, Profile: ProfileNameKubernetesClient,
				RawSubject: kubeClientSubject(t, "alice", tc.groups), KubernetesReservedIdentity: true,
				Validity: 48 * time.Hour,
			})
			if !errors.Is(err, tc.want) {
				t.Fatalf("48h: err = %v, want %v", err, tc.want)
			}
			if _, err := c.SignCSR(context.Background(), csr, &SignOptions{
				TenantID: testTenant, Signer: tc.ca.key, IssuerCert: tc.ca.cert, Profile: ProfileNameKubernetesClient,
				RawSubject: kubeClientSubject(t, "alice", tc.groups), KubernetesReservedIdentity: true,
				Validity: kubernetesReservedMaxLifetime,
			}); err != nil {
				t.Fatalf("%v: %v", kubernetesReservedMaxLifetime, err)
			}
		})
	}
}

// TestKubernetesProfiles_KeypairPathChecksTheKeyThatSigns proves the issuer
// check reads the key and certificate that actually sign: a keypair request
// naming a cluster CA's key and certificate on the request itself is signed
// by the CA's own key, which never issues a Kubernetes certificate.
func TestKubernetesProfiles_KeypairPathChecksTheKeyThatSigns(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	issued, err := c.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
		TenantID:   testTenant,
		Subject:    Subject{CommonName: "kube-apiserver"},
		SANS:       &SubjectAlternativeNames{DNS: []string{"kubernetes.default.svc"}},
		Signer:     k.key,
		IssuerCert: k.cert,
	}, ProfileNameKubernetesServing)
	if !errors.Is(err, ErrKubernetesIssuer) {
		t.Fatalf("err = %v, want ErrKubernetesIssuer", err)
	}
	if issued != nil {
		t.Fatal("the CA's own key issued a Kubernetes certificate")
	}
}

// TestKubernetesCA_IssuesOnlyTheKubernetesProfiles proves a Kubernetes CA's
// role binds outside the Kubernetes profiles too: under any other profile,
// the default one included, it issues nothing, so a front-proxy CA cannot
// issue a client certificate free of the reserved-identity permission and
// its lifetime bound.
func TestKubernetesCA_IssuesOnlyTheKubernetesProfiles(t *testing.T) {
	c := setupTestCA(t)
	key := newECKey(t, elliptic.P256())
	csr := kubeCSR(t, key, pkix.Name{CommonName: "admin", Organization: []string{"system:masters"}}, nil, nil, nil)
	for _, role := range []kubernetesCARole{kubernetesRoleCluster, kubernetesRoleFrontProxy, kubernetesRoleServing} {
		issuer := kubeRoleCA(t, c, testTenant, role)
		for _, profile := range []string{"", ProfileNameIPsecVTEP} {
			t.Run(role.String()+" "+profile, func(t *testing.T) {
				opts := &SignOptions{TenantID: testTenant, Signer: issuer.key, IssuerCert: issuer.cert, Profile: profile}
				if profile != "" {
					opts.SANS = &SubjectAlternativeNames{IPs: []string{"10.9.0.1"}}
				}
				_, err := c.SignCSR(context.Background(), csr, opts)
				if !errors.Is(err, ErrKubernetesIssuer) {
					t.Fatalf("err = %v, want ErrKubernetesIssuer", err)
				}
			})
		}
	}
}

// renamedKubernetesProfile carries a Kubernetes profile's name on another
// type, as a registry that replaced the profile under that name would.
type renamedKubernetesProfile struct {
	ProfileProvider
}

func (renamedKubernetesProfile) Name() string { return ProfileNameKubernetesClient }

// TestKubernetesCA_ConfinementBindsTheProfileType proves a Kubernetes CA's
// confinement checks the profile's type, not its name: a provider named
// kubernetes-client that is not this package's profile is refused.
func TestKubernetesCA_ConfinementBindsTheProfileType(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	for _, profile := range []ProfileProvider{NewKubernetesClientProfile(), NewKubernetesServingProfile()} {
		if err := checkKubernetesCARoleUse(profile, k.cert); err != nil {
			t.Errorf("%s: %v, want accepted", profile.Name(), err)
		}
	}
	renamed := renamedKubernetesProfile{ProfileProvider: NewKubernetesServingProfile()}
	if err := checkKubernetesCARoleUse(renamed, k.cert); !errors.Is(err, ErrKubernetesIssuer) {
		t.Fatalf("renamed profile: err = %v, want ErrKubernetesIssuer", err)
	}
	if _, err := (&Issuer{Signer: k.key, Certificate: k.cert}).Template(&CertificateSpec{Serial: big.NewInt(1), Profile: renamed}); !errors.Is(err, ErrKubernetesIssuer) {
		t.Fatalf("Template with the renamed profile: err = %v, want ErrKubernetesIssuer", err)
	}
}

// TestKubernetesProfiles_KeypairPathRefused proves IssueCertificateWithProfile,
// which signs with the CA's own key, refuses both Kubernetes profiles and
// stores nothing.
func TestKubernetesProfiles_KeypairPathRefused(t *testing.T) {
	c := setupTestCA(t)
	for _, profile := range []string{ProfileNameKubernetesClient, ProfileNameKubernetesServing} {
		t.Run(profile, func(t *testing.T) {
			name := "keypair-" + profile
			_, err := c.IssueCertificateWithProfile(context.Background(), &CertificateRequest{
				TenantID: testTenant, Subject: Subject{CommonName: name}, Valid: 1,
			}, profile)
			if !errors.Is(err, ErrKubernetesIssuer) {
				t.Fatalf("err = %v, want ErrKubernetesIssuer", err)
			}
			if _, err := c.certStore.GetCertificate(name); !errors.Is(err, certstore.ErrCertNotFound) {
				t.Fatalf("stored certificate lookup: err = %v, want ErrCertNotFound", err)
			}
		})
	}
}

// TestKubernetesCA_SharedIssuerRefusesOtherProfiles drives the shared Issuer
// directly, as every issuance path does: under a Kubernetes CA, Issue and
// Template refuse any profile but the Kubernetes ones, and Sign, which takes
// no profile, refuses outright. A CA without a role marker still signs.
func TestKubernetesCA_SharedIssuerRefusesOtherProfiles(t *testing.T) {
	c := setupTestCA(t)
	leaf := newECKey(t, elliptic.P256())
	for _, role := range []kubernetesCARole{kubernetesRoleCluster, kubernetesRoleFrontProxy, kubernetesRoleServing} {
		k := kubeRoleCA(t, c, testTenant, role)
		iss := &Issuer{Signer: k.key, Certificate: k.cert}
		spec := &CertificateSpec{
			Serial: big.NewInt(42), Profile: NewIPsecVTEPProfile(), PublicKey: leaf.Public(),
			Subject:   pkix.Name{CommonName: "vtep", OrganizationalUnit: []string{testTenant}},
			NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		}
		if _, err := iss.Template(spec); !errors.Is(err, ErrKubernetesIssuer) {
			t.Errorf("%s: Template err = %v, want ErrKubernetesIssuer", role, err)
		}
		if _, err := iss.Issue(rand.Reader, spec); !errors.Is(err, ErrKubernetesIssuer) {
			t.Errorf("%s: Issue err = %v, want ErrKubernetesIssuer", role, err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(43), Subject: pkix.Name{CommonName: "raw"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
		if _, err := iss.Sign(rand.Reader, template, leaf.Public()); !errors.Is(err, ErrKubernetesIssuer) {
			t.Errorf("%s: Sign err = %v, want ErrKubernetesIssuer", role, err)
		}
	}
	plain := kubeIssuerCert(t, c, &x509.Certificate{
		Subject: pkix.Name{CommonName: "plain CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign,
	}, "")
	template := &x509.Certificate{SerialNumber: big.NewInt(44), Subject: pkix.Name{CommonName: "raw"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	if _, err := (&Issuer{Signer: plain.key, Certificate: plain.cert}).Sign(rand.Reader, template, leaf.Public()); err != nil {
		t.Fatalf("Sign under a CA with no role marker: %v", err)
	}
}

// TestKubernetesClient_SameUserInTwoTenantsKeepsBoth proves two tenants'
// certificates for one Kubernetes user do not replace each other in the
// CA's store, which is keyed by common name: a Kubernetes user is scoped
// to its cluster, so neither is stored by name, and each stays revocable
// by serial on its own.
func TestKubernetesClient_SameUserInTwoTenantsKeepsBoth(t *testing.T) {
	c := setupTestCA(t)
	const otherTenant = "tenant-other"
	issue := func(tenant string) *x509.Certificate {
		t.Helper()
		k := kubeCluster(t, c, tenant)
		subject, err := KubernetesClientSubject("alice", []string{"dev"}, tenant)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := c.SignCSR(context.Background(), kubeCSR(t, newECKey(t, elliptic.P256()), pkix.Name{}, nil, nil, nil), &SignOptions{
			TenantID: tenant, Signer: k.key, IssuerCert: k.cert,
			Profile: ProfileNameKubernetesClient, RawSubject: subject,
		})
		if err != nil {
			t.Fatalf("sign for %s: %v", tenant, err)
		}
		return cert
	}
	first, second := issue(testTenant), issue(otherTenant)
	if stored, err := c.certStore.GetCertificate("alice"); err == nil {
		t.Fatalf("a Kubernetes user is stored by name (serial %v), so one tenant's certificate replaces another's", stored.SerialNumber)
	}
	for cert, tenant := range map[*x509.Certificate]string{first: testTenant, second: otherTenant} {
		got, err := c.CertificateTenant(context.Background(), cert.SerialNumber)
		if err != nil || got != tenant {
			t.Errorf("tenant of %v = %q, %v; want %q", cert.SerialNumber, got, err, tenant)
		}
	}
	if err := c.RevokeCert(context.Background(), first, RevokeOptions{}); err != nil {
		t.Fatalf("revoke: %v", err)
	}
	if revoked, err := c.IsRevoked(first.SerialNumber); err != nil || !revoked {
		t.Errorf("first revoked = %v, %v", revoked, err)
	}
	if revoked, err := c.IsRevoked(second.SerialNumber); err != nil || revoked {
		t.Errorf("second revoked = %v, %v", revoked, err)
	}
}

// TestKubernetesClient_CSRWithAnyAlternativeNameIsRefused proves a CSR
// whose subject alternative name extension carries only a name type the
// parser does not surface (a registeredID) is refused like any other.
func TestKubernetesClient_CSRWithAnyAlternativeNameIsRefused(t *testing.T) {
	c := setupTestCA(t)
	k := kubeCluster(t, c, testTenant)
	key := newECKey(t, elliptic.P256())
	oid, err := asn1.Marshal(asn1.ObjectIdentifier{1, 2, 3, 4})
	if err != nil {
		t.Fatal(err)
	}
	var encoded asn1.RawValue
	if _, err := asn1.Unmarshal(oid, &encoded); err != nil {
		t.Fatal(err)
	}
	san, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 8, Bytes: encoded.Bytes}})
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		ExtraExtensions: []pkix.Extension{{Id: oidSubjectAltNameExt, Value: san}},
	}, key)
	if err != nil {
		t.Fatalf("create csr: %v", err)
	}
	_, err = c.SignCSR(context.Background(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), &SignOptions{
		TenantID: testTenant, Signer: k.key, IssuerCert: k.cert,
		Profile:    ProfileNameKubernetesClient,
		RawSubject: kubeClientSubject(t, "alice", []string{"dev"}),
	})
	if !errors.Is(err, ErrKubernetesCSRNamesIdentity) {
		t.Fatalf("err = %v, want ErrKubernetesCSRNamesIdentity", err)
	}
}
