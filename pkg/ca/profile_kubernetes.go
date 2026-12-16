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
	"crypto"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// Registry names of the Kubernetes PKI profiles (docs/kubernetes-pki).
const (
	// ProfileNameKubernetesClient is the profile of a Kubernetes client
	// certificate: the API server's x509 authenticator reads the user from
	// the subject CN and the groups from the subject O values.
	ProfileNameKubernetesClient = "kubernetes-client"

	// ProfileNameKubernetesServing is the profile of a Kubernetes serving
	// certificate (API server, kubelet or front proxy listener). It asserts
	// serverAuth only, so it does not serve an etcd peer, which needs
	// clientAuth as well.
	ProfileNameKubernetesServing = "kubernetes-serving"
)

// kubernetesReservedPrefixes are the namespaces whose names Kubernetes or
// its standard installer bind to privileges:
//
//   - system: Kubernetes keeps for its own identities. system:masters
//     bypasses every authorizer of the API server, and the
//     system:node:<name> users with the system:nodes group, the
//     system:kube-controller-manager and system:kube-scheduler users and the
//     other system: names are what the node authorizer and the built-in RBAC
//     bindings grant privileges to.
//   - kubeadm: kubeadm binds to its own roles; since v1.29 its admin.conf
//     carries O=kubeadm:cluster-admins, which the kubeadm:cluster-admins
//     ClusterRoleBinding makes cluster-admin.
//
// RBAC can grant any privilege to any name, so this set covers only the
// names privileged on every cluster or on every kubeadm-built one. Which
// other users and groups a given cluster privileges the CA cannot know: the
// issuer decides which users and groups a caller may have named before it
// calls SignCSR (docs/kubernetes-pki).
var kubernetesReservedPrefixes = []string{"system:", "kubeadm:"}

// IsKubernetesReservedIdentity reports whether name, a user or a group, is
// in the reserved set: every name in a kubernetesReservedPrefixes
// namespace. A kubernetes-client certificate naming one needs
// SignOptions.KubernetesReservedIdentity, the issuer's own permission, on
// top of the permission to issue kubernetes-client certificates at all.
func IsKubernetesReservedIdentity(name string) bool {
	for _, prefix := range kubernetesReservedPrefixes {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// Lifetimes of the Kubernetes PKI profiles. Both renew through ACME ARI,
// so they stay short.
const (
	kubernetesClientDefaultLifetime  = 24 * time.Hour
	kubernetesClientMaxLifetime      = 30 * 24 * time.Hour
	kubernetesServingDefaultLifetime = 30 * 24 * time.Hour
	kubernetesServingMaxLifetime     = 90 * 24 * time.Hour
)

// Errors of the Kubernetes PKI profiles.
var (
	// ErrKubernetesCSRNamesIdentity reports a kubernetes-client CSR that
	// names groups, a tenant or subject alternative names of its own: the
	// user and its groups come from the issuer, never from the CSR.
	ErrKubernetesCSRNamesIdentity = errors.New("ca: a kubernetes-client CSR must not name its own groups, tenant or alternative names")

	// ErrKubernetesSubjectFromIssuer reports a kubernetes-client
	// certificate whose subject was not supplied whole by the issuer
	// (SignOptions.RawSubject), or that lacks the user or the tenant.
	ErrKubernetesSubjectFromIssuer = errors.New("ca: a kubernetes-client subject comes whole from the issuer: CN user, O groups, OU[0] tenant")

	// ErrKubernetesTenantMismatch reports a kubernetes-client issuance
	// without a tenant, or whose subject OU[0] is not the issuing tenant.
	ErrKubernetesTenantMismatch = errors.New("ca: a kubernetes-client subject must name the issuing tenant as OU[0]")

	// ErrKubernetesReservedIdentity reports a kubernetes-client subject
	// naming a reserved user or group (IsKubernetesReservedIdentity)
	// without SignOptions.KubernetesReservedIdentity.
	ErrKubernetesReservedIdentity = errors.New("ca: a reserved Kubernetes identity needs its own permission")

	// ErrKubernetesProfileExtension reports an issuer-supplied pre-encoded
	// extension that would replace the key usage, extended key usage or
	// basic constraints a Kubernetes profile sets.
	ErrKubernetesProfileExtension = errors.New("ca: a Kubernetes profile sets its own key usage, extended key usage and basic constraints")

	// ErrKubernetesIssuer reports a Kubernetes issuance that is not signed
	// by a cluster CA of the issuing tenant (checkKubernetesIssuer): the
	// CA's own key, an issuer that is not a CA, an issuer whose key is not
	// the signer's, or one whose subject OU is not the issuing tenant.
	ErrKubernetesIssuer = errors.New("ca: a Kubernetes certificate is issued only by a cluster CA of the issuing tenant")
)

// checkKubernetesIssuer refuses a Kubernetes issuance unless it is signed by
// a cluster CA of the issuing tenant: the caller signs with that CA's key
// (SignOptions.Signer) under its certificate (SignOptions.IssuerCert), the
// certificate is a CA allowed to sign certificates, its key is the signer's
// and its subject names the issuing tenant as its one OU. The CA's own key,
// which signs for every tenant, never issues a Kubernetes certificate: a
// cluster trusts only its own cluster CA (docs/kubernetes-pki), and a
// certificate the shared key signed would reach every cluster that trusted
// the shared CA.
func checkKubernetesIssuer(profile string, request *CertificateRequest) error {
	if request == nil || request.TenantID == "" {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": no issuing tenant"}
	}
	if request.Signer == nil || request.IssuerCert == nil {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": the CA's own key never issues; sign with the tenant's cluster CA"}
	}
	issuer := request.IssuerCert
	name := strconv.Quote(issuer.Subject.CommonName)
	if !issuer.BasicConstraintsValid || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " is not a CA allowed to sign certificates"}
	}
	signerKey, comparable := request.Signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !comparable || !signerKey.Equal(issuer.PublicKey) {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": the signer's key is not the key of issuer " + name}
	}
	if len(issuer.Subject.OrganizationalUnit) != 1 || issuer.Subject.OrganizationalUnit[0] != request.TenantID {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " does not name the issuing tenant as its one OU"}
	}
	return nil
}

// kubernetesKeyPolicy is the key policy of both Kubernetes profiles: ECDSA
// P-256 (the crypto-agility default) or P-384, or RSA of at least 2048 bits.
// Ed25519 is refused: kubeadm, the kubelet's certificate manager and most
// Kubernetes client libraries do not generate or load it.
func kubernetesKeyPolicy() keyPolicy {
	return keyPolicy{
		curves:     map[elliptic.Curve]bool{elliptic.P256(): true, elliptic.P384(): true},
		minRSABits: 2048,
	}
}

// buildTagProfiles returns the profiles compiled in by the kubernetes build
// tag.
func buildTagProfiles() []ProfileProvider {
	return []ProfileProvider{NewKubernetesClientProfile(), NewKubernetesServingProfile()}
}

// KubernetesClientSubject encodes the subject of a kubernetes-client
// certificate, for SignOptions.RawSubject: OU tenant first, then O for each
// group in order, then CN user, each attribute its own RDN so that the
// tenant stays OU[0] and the groups keep their order. The user and the
// tenant are required; a group may not be empty or repeated.
func KubernetesClientSubject(user string, groups []string, tenant string) ([]byte, error) {
	if user == "" || tenant == "" {
		return nil, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: "user and tenant are required"}
	}
	seen := make(map[string]bool, len(groups))
	rdns := pkix.RDNSequence{
		{{Type: asn1.ObjectIdentifier{2, 5, 4, 11}, Value: tenant}},
	}
	for _, g := range groups {
		if g == "" || seen[g] {
			return nil, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: "group " + strconv.Quote(g) + " is empty or repeated"}
		}
		seen[g] = true
		rdns = append(rdns, pkix.RelativeDistinguishedNameSET{{Type: asn1.ObjectIdentifier{2, 5, 4, 10}, Value: g}})
	}
	rdns = append(rdns, pkix.RelativeDistinguishedNameSET{{Type: asn1.ObjectIdentifier{2, 5, 4, 3}, Value: user}})
	raw, err := asn1.Marshal(rdns)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrKubernetesSubjectFromIssuer, Detail: "encode subject", Cause: err}
	}
	return raw, nil
}

// kubernetesSubjectAttributes are the only attributes a kubernetes-client
// subject carries: OU (the tenant), O (the groups) and CN (the user).
var kubernetesSubjectAttributes = []asn1.ObjectIdentifier{
	{2, 5, 4, 11}, // organizationalUnitName
	{2, 5, 4, 10}, // organizationName
	{2, 5, 4, 3},  // commonName
}

// decodeKubernetesClientSubject decodes and checks a kubernetes-client raw
// subject: it must decode whole, carry only OU, O and CN attributes as
// strings, exactly one non-empty OU, one non-empty CN and no empty O.
func decodeKubernetesClientSubject(profile string, raw []byte) (pkix.Name, error) {
	var subject pkix.Name
	if len(raw) == 0 {
		return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": no issuer-supplied subject"}
	}
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(raw, &rdns); err != nil || len(rest) != 0 {
		return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": subject does not decode"}
	}
	cns := 0
	for _, rdn := range rdns {
		for _, atv := range rdn {
			known := false
			for _, oid := range kubernetesSubjectAttributes {
				if atv.Type.Equal(oid) {
					known = true
					break
				}
			}
			if !known {
				return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": subject attribute " + atv.Type.String() + " is not OU, O or CN"}
			}
			if _, isString := atv.Value.(string); !isString {
				return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": subject attribute " + atv.Type.String() + " is not a string"}
			}
			if atv.Type.Equal(kubernetesSubjectAttributes[2]) {
				cns++
			}
		}
	}
	subject.FillFromRDNSequence(&rdns)
	if cns != 1 || subject.CommonName == "" {
		return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": exactly one user (CN) is required"}
	}
	if len(subject.OrganizationalUnit) != 1 || subject.OrganizationalUnit[0] == "" {
		return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": the tenant must be the one OU"}
	}
	for _, g := range subject.Organization {
		if g == "" {
			return subject, &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: profile + ": empty group"}
		}
	}
	return subject, nil
}

// kubernetesProfileExtensions are the extensions a Kubernetes profile sets
// itself: an issuer-supplied pre-encoded copy would replace the one
// CreateCertificate generates, and with it the profile's key usage, its one
// extended key usage or its IsCA=false.
var kubernetesProfileExtensions = []asn1.ObjectIdentifier{
	oidKeyUsageExt,
	oidBasicConstraintsExt,
	oidExtKeyUsageExt,
}

// refuseIssuerExtensions refuses a subject alternative name carried as a
// pre-encoded extension, and any pre-encoded extension that would replace
// one the profile sets (kubernetesProfileExtensions).
func refuseIssuerExtensions(profile string, exts []pkix.Extension) error {
	for _, ext := range exts {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: profile}
		}
		for _, own := range kubernetesProfileExtensions {
			if ext.Id.Equal(own) {
				return &errs.Detail{Err: ErrKubernetesProfileExtension, Detail: profile + ": extension " + ext.Id.String()}
			}
		}
	}
	return nil
}

// =============================================================================
// kubernetes-client
// =============================================================================

// kubernetesClientProfile issues Kubernetes client certificates.
type kubernetesClientProfile struct {
	baseProfile
	keys keyPolicy
}

// NewKubernetesClientProfile creates the profile of a Kubernetes client
// certificate (docs/kubernetes-pki).
//
//   - Not a CA. Key usage digitalSignature (plus keyEncipherment for RSA);
//     extended key usage clientAuth only.
//   - Subject: supplied whole by the issuer on SignOptions.RawSubject
//     (KubernetesClientSubject): CN the user, one O per group, the tenant in
//     OU[0]. The CSR contributes its key only, and a CSR that names
//     groups, a tenant or any alternative name is refused.
//   - Tenant: OU[0] is the issuing tenant. SignCSR writes the caller's
//     SignOptions.TenantID there in place of any OU the issuer named
//     (StampTenant), and Apply refuses an issuance without a tenant or
//     whose OU[0] is not that tenant (ErrKubernetesTenantMismatch).
//     The API server's x509 authenticator reads only CN and O, never OU, so
//     OU[0] keeps the tenant for go-xkms (revocation, audit), not for the
//     cluster.
//   - Issuer: a cluster CA of the issuing tenant, never the CA's own key
//     (checkKubernetesIssuer, ErrKubernetesIssuer). What stops one
//     tenant's certificate from authenticating to another tenant's cluster
//     is that each cluster trusts only its own cluster CA, and that CA
//     signs for its tenant only (docs/kubernetes-pki).
//   - Reserved identities: a user or group in the system: or kubeadm:
//     namespace
//     (IsKubernetesReservedIdentity) is refused unless the issuer grants
//     SignOptions.KubernetesReservedIdentity (ErrKubernetesReservedIdentity).
//   - No subject alternative name, and no issuer extension that replaces
//     the key usage, extended key usage or basic constraints
//     (ErrKubernetesProfileExtension).
//   - Keys: kubernetesKeyPolicy.
//   - Lifetime: 24 hours by default, 30 days at most; renewal is ACME ARI.
func NewKubernetesClientProfile() ProfileProvider {
	return &kubernetesClientProfile{
		baseProfile: baseProfile{
			name:                  ProfileNameKubernetesClient,
			keyUsage:              x509.KeyUsageDigitalSignature,
			extKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
			defaultValidity:       1,
			basicConstraintsValid: true,
		},
		keys: kubernetesKeyPolicy(),
	}
}

// DefaultLifetime implements LifetimeBoundedProfile.
func (p *kubernetesClientProfile) DefaultLifetime() time.Duration {
	return kubernetesClientDefaultLifetime
}

// MaxLifetime implements LifetimeBoundedProfile.
func (p *kubernetesClientProfile) MaxLifetime() time.Duration { return kubernetesClientMaxLifetime }

// Apply implements ProfileProvider.
func (p *kubernetesClientProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.baseProfile.Apply(template, request); err != nil {
		return err
	}
	template.IsCA = false
	if _, isRSA := template.PublicKey.(*rsa.PublicKey); isRSA {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	subject, err := decodeKubernetesClientSubject(p.name, template.RawSubject)
	if err != nil {
		return err
	}
	if request == nil || request.TenantID == "" {
		return &errs.Detail{Err: ErrKubernetesTenantMismatch, Detail: p.name + ": no issuing tenant"}
	}
	if subject.OrganizationalUnit[0] != request.TenantID {
		return &errs.Detail{Err: ErrKubernetesTenantMismatch, Detail: p.name + ": OU[0] " + strconv.Quote(subject.OrganizationalUnit[0]) + " is not the issuing tenant"}
	}
	if err := checkKubernetesIssuer(p.name, request); err != nil {
		return err
	}
	if !request.KubernetesReservedIdentity {
		if IsKubernetesReservedIdentity(subject.CommonName) {
			return &errs.Detail{Err: ErrKubernetesReservedIdentity, Detail: p.name + ": user " + strconv.Quote(subject.CommonName)}
		}
		for _, g := range subject.Organization {
			if IsKubernetesReservedIdentity(g) {
				return &errs.Detail{Err: ErrKubernetesReservedIdentity, Detail: p.name + ": group " + strconv.Quote(g)}
			}
		}
	}
	return nil
}

// ValidateCSR implements CSRValidator: the CSR may carry a CommonName (it
// is ignored) and nothing else that names an identity. Other CSR
// extensions are not inspected: SignCSR never copies a CSR's extensions
// into the certificate (only SignOptions.ExtraExtensions reach it), and
// ValidateTemplate refuses a subject alternative name however it arrives.
func (p *kubernetesClientProfile) ValidateCSR(csr *x509.CertificateRequest) error {
	if len(csr.Subject.Organization) > 0 {
		return &errs.Detail{Err: ErrKubernetesCSRNamesIdentity, Detail: p.name + ": the CSR names groups"}
	}
	if len(csr.Subject.OrganizationalUnit) > 0 {
		return &errs.Detail{Err: ErrKubernetesCSRNamesIdentity, Detail: p.name + ": the CSR names an organizational unit"}
	}
	if len(csr.DNSNames) > 0 || len(csr.IPAddresses) > 0 || len(csr.EmailAddresses) > 0 || len(csr.URIs) > 0 {
		return &errs.Detail{Err: ErrKubernetesCSRNamesIdentity, Detail: p.name + ": the CSR names subject alternative names"}
	}
	return nil
}

// ValidateTemplate implements TemplateValidator.
func (p *kubernetesClientProfile) ValidateTemplate(template *x509.Certificate) error {
	if _, err := decodeKubernetesClientSubject(p.name, template.RawSubject); err != nil {
		return err
	}
	if len(template.DNSNames) > 0 || len(template.IPAddresses) > 0 || len(template.EmailAddresses) > 0 || len(template.URIs) > 0 {
		return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: p.name}
	}
	if err := refuseIssuerExtensions(p.name, template.ExtraExtensions); err != nil {
		return err
	}
	return p.keys.check(p.name, template.PublicKey)
}

// =============================================================================
// kubernetes-serving
// =============================================================================

// kubernetesServingProfile issues Kubernetes serving certificates.
type kubernetesServingProfile struct {
	baseProfile
	keys keyPolicy
}

// NewKubernetesServingProfile creates the profile of a Kubernetes serving
// certificate (docs/kubernetes-pki).
//
//   - Not a CA. Key usage digitalSignature (plus keyEncipherment for RSA);
//     extended key usage serverAuth only.
//   - Names: DNS names and IP addresses taken only from the issuer
//     (CallerSANProfile), never the CSR; at least one; URI and email names
//     are refused. The profile does not bind the names to a cluster: each
//     cluster's serving CA is the only issuer of that cluster's serving
//     certificates, and a client of the cluster trusts only it
//     (docs/kubernetes-pki).
//   - Issuer: a cluster CA of the issuing tenant, never the CA's own key
//     (checkKubernetesIssuer, ErrKubernetesIssuer).
//   - No issuer extension that replaces the key usage, extended key usage
//     or basic constraints (ErrKubernetesProfileExtension).
//   - Keys: kubernetesKeyPolicy.
//   - Lifetime: 30 days by default, 90 days at most; renewal is ACME ARI.
func NewKubernetesServingProfile() ProfileProvider {
	return &kubernetesServingProfile{
		baseProfile: baseProfile{
			name:                  ProfileNameKubernetesServing,
			keyUsage:              x509.KeyUsageDigitalSignature,
			extKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			defaultValidity:       int(kubernetesServingDefaultLifetime / (24 * time.Hour)),
			basicConstraintsValid: true,
		},
		keys: kubernetesKeyPolicy(),
	}
}

// CallerSuppliedSANs implements CallerSANProfile.
func (p *kubernetesServingProfile) CallerSuppliedSANs() bool { return true }

// DefaultLifetime implements LifetimeBoundedProfile.
func (p *kubernetesServingProfile) DefaultLifetime() time.Duration {
	return kubernetesServingDefaultLifetime
}

// MaxLifetime implements LifetimeBoundedProfile.
func (p *kubernetesServingProfile) MaxLifetime() time.Duration { return kubernetesServingMaxLifetime }

// Apply implements ProfileProvider.
func (p *kubernetesServingProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.baseProfile.Apply(template, request); err != nil {
		return err
	}
	if err := checkKubernetesIssuer(p.name, request); err != nil {
		return err
	}
	template.IsCA = false
	if _, isRSA := template.PublicKey.(*rsa.PublicKey); isRSA {
		template.KeyUsage |= x509.KeyUsageKeyEncipherment
	}
	return nil
}

// ValidateTemplate implements TemplateValidator.
func (p *kubernetesServingProfile) ValidateTemplate(template *x509.Certificate) error {
	if len(template.DNSNames) == 0 && len(template.IPAddresses) == 0 {
		return &errs.Detail{Err: ErrInvalidSAN, Detail: p.name + ": at least one DNS name or IP address is required"}
	}
	if len(template.URIs) > 0 || len(template.EmailAddresses) > 0 {
		return &errs.Detail{Err: ErrInvalidSAN, Detail: p.name + ": URI and email names are not permitted"}
	}
	if err := refuseIssuerExtensions(p.name, template.ExtraExtensions); err != nil {
		return err
	}
	return p.keys.check(p.name, template.PublicKey)
}
