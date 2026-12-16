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
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"strconv"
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
	// certificate (API server, kubelet, etcd peer or front proxy listener).
	ProfileNameKubernetesServing = "kubernetes-serving"
)

// KubernetesReservedGroups is the reserved group set: a client certificate
// naming one of these groups needs its own permission from the issuer, on
// top of the permission to issue kubernetes-client certificates at all.
// system:masters bypasses every authorizer of the API server.
var KubernetesReservedGroups = []string{"system:masters"}

// IsKubernetesReservedGroup reports whether group is in the reserved set.
func IsKubernetesReservedGroup(group string) bool {
	for _, g := range KubernetesReservedGroups {
		if g == group {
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
)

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

// refuseSANExtension refuses a subject alternative name carried as a
// pre-encoded extension.
func refuseSANExtension(profile string, exts []pkix.Extension) error {
	for _, ext := range exts {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: profile}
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
//   - No subject alternative name.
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
	return nil
}

// ValidateCSR implements CSRValidator: the CSR may carry a CommonName (it
// is ignored) and nothing else that names an identity.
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
	if len(template.RawSubject) == 0 {
		return &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: p.name + ": no issuer-supplied subject"}
	}
	var rdns pkix.RDNSequence
	if rest, err := asn1.Unmarshal(template.RawSubject, &rdns); err != nil || len(rest) != 0 {
		return &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: p.name + ": subject does not decode"}
	}
	var subject pkix.Name
	subject.FillFromRDNSequence(&rdns)
	if subject.CommonName == "" {
		return &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: p.name + ": no user (CN)"}
	}
	if len(subject.OrganizationalUnit) != 1 || subject.OrganizationalUnit[0] == "" {
		return &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: p.name + ": the tenant must be the one OU"}
	}
	for _, g := range subject.Organization {
		if g == "" {
			return &errs.Detail{Err: ErrKubernetesSubjectFromIssuer, Detail: p.name + ": empty group"}
		}
	}
	if len(template.DNSNames) > 0 || len(template.IPAddresses) > 0 || len(template.EmailAddresses) > 0 || len(template.URIs) > 0 {
		return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: p.name}
	}
	if err := refuseSANExtension(p.name, template.ExtraExtensions); err != nil {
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
//     are refused.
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
	if err := refuseSANExtension(p.name, template.ExtraExtensions); err != nil {
		return err
	}
	return p.keys.check(p.name, template.PublicKey)
}
