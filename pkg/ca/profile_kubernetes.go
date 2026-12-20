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
	kubernetesClientDefaultLifetime = 24 * time.Hour
	kubernetesClientMaxLifetime     = 30 * 24 * time.Hour
	// kubernetesReservedMaxLifetime bounds a kubernetes-client certificate
	// that names a reserved identity or is issued under a front-proxy CA:
	// the API server checks no revocation of client certificates
	// (docs/kubernetes-pki), so its lifetime is all that ends one that
	// leaked.
	kubernetesReservedMaxLifetime    = 24 * time.Hour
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
	// by a Kubernetes CA of the issuing tenant whose role allows the profile
	// (checkKubernetesIssuer, checkKubernetesRole): the CA's own key, an
	// issuer that is not a CA, whose key is not the signer's, whose subject
	// OU is not the issuing tenant, that this CA did not issue to that
	// tenant, that is expired or revoked, that carries no role, or whose
	// role never issues the profile.
	ErrKubernetesIssuer = errors.New("ca: a Kubernetes certificate is issued only by a cluster CA of the issuing tenant")
)

// kubernetesCARole is the role of an issuing Kubernetes CA, which the CA
// certificate carries as one certificate policy under
// oidKubernetesCARole (docs/kubernetes-pki): the cluster CA (the cluster's
// --client-ca-file), the front-proxy CA (its --requestheader-client-ca-file)
// or a serving CA. The profiles read it from the issuer certificate and
// refuse every profile and role pair docs/kubernetes-pki does not allow
// (checkKubernetesRole).
type kubernetesCARole int

const (
	kubernetesRoleCluster kubernetesCARole = iota + 1
	kubernetesRoleFrontProxy
	kubernetesRoleServing
)

// String names the role as docs/kubernetes-pki does.
func (r kubernetesCARole) String() string {
	switch r {
	case kubernetesRoleCluster:
		return "cluster"
	case kubernetesRoleFrontProxy:
		return "front-proxy"
	case kubernetesRoleServing:
		return "serving"
	}
	return "role " + strconv.Itoa(int(r))
}

// kubernetesCARolePolicy returns the certificate policy that marks a CA
// certificate with role r.
func kubernetesCARolePolicy(r kubernetesCARole) x509.OID {
	return mustParseOID(oidKubernetesCARole.String() + "." + strconv.Itoa(int(r)))
}

// kubernetesCARoleOf reads the role of issuer: exactly one certificate
// policy under oidKubernetesCARole, and one of the three roles. No role,
// two roles or an unknown child of the arc is refused.
func kubernetesCARoleOf(profile string, issuer *x509.Certificate) (kubernetesCARole, error) {
	arc := oidKubernetesCARole.String() + "."
	var role kubernetesCARole
	for _, policy := range issuer.Policies {
		if !strings.HasPrefix(policy.String(), arc) {
			continue
		}
		var found kubernetesCARole
		for _, r := range []kubernetesCARole{kubernetesRoleCluster, kubernetesRoleFrontProxy, kubernetesRoleServing} {
			if policy.Equal(kubernetesCARolePolicy(r)) {
				found = r
			}
		}
		if found == 0 {
			return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer role " + policy.String() + " is unknown"}
		}
		if role != 0 {
			return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer carries more than one Kubernetes CA role"}
		}
		role = found
	}
	if role == 0 {
		return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer carries no Kubernetes CA role"}
	}
	return role, nil
}

// checkKubernetesRole refuses a profile and issuer role pair
// docs/kubernetes-pki does not allow:
//
//   - kubernetes-client: under a cluster CA; under a front-proxy CA only
//     with SignOptions.KubernetesReservedIdentity, because the API server
//     takes any user and group, system:masters included, from the request
//     headers of a client the front-proxy CA certified; never under a
//     serving CA.
//   - kubernetes-serving: under a cluster CA or a serving CA; never under
//     a front-proxy CA.
func checkKubernetesRole(profile string, role kubernetesCARole, reservedPermission bool) error {
	switch {
	case profile == ProfileNameKubernetesClient && role == kubernetesRoleFrontProxy && !reservedPermission:
		return &errs.Detail{Err: ErrKubernetesReservedIdentity, Detail: profile + ": a client of the front-proxy CA asserts any user and group"}
	case profile == ProfileNameKubernetesClient && role == kubernetesRoleServing,
		profile == ProfileNameKubernetesServing && role == kubernetesRoleFrontProxy:
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": a " + role.String() + " CA never issues " + profile + " certificates"}
	}
	return nil
}

// checkKubernetesCARoleUse refuses an issuance under a Kubernetes CA
// (hasKubernetesCARole) through any profile but kubernetes-client and
// kubernetes-serving, which check the role and profile pair themselves
// (checkKubernetesRole). Without it a front-proxy CA could issue, under
// the default profile, a client certificate the API server takes any user
// and group from, without SignOptions.KubernetesReservedIdentity or the
// reserved lifetime bound.
func checkKubernetesCARoleUse(profile ProfileProvider, issuer *x509.Certificate) error {
	if !hasKubernetesCARole(issuer) {
		return nil
	}
	if isKubernetesProfile(profile) {
		return nil
	}
	name := ""
	if profile != nil {
		name = profile.Name()
	}
	return &errs.Detail{Err: ErrKubernetesIssuer, Detail: "profile " + strconv.Quote(name) + ": a Kubernetes CA issues only the kubernetes-client and kubernetes-serving profiles"}
}

// isKubernetesProfile reports whether profile is one of this package's own
// Kubernetes profiles. It checks the concrete type, never the name: a
// registry may replace the profile registered under a Kubernetes profile's
// name, and only these types enforce the issuer, identity, key and lifetime
// policy a Kubernetes CA requires.
func isKubernetesProfile(profile ProfileProvider) bool {
	switch profile.(type) {
	case *kubernetesClientProfile, *kubernetesServingProfile:
		return true
	}
	return false
}

// refuseKubernetesKeypairIssuance refuses the Kubernetes profiles on the
// keypair-issuance path (IssueCertificateWithProfile) before any key is
// generated: that path signs with the CA's own key, which never issues a
// Kubernetes certificate.
func refuseKubernetesKeypairIssuance(profile ProfileProvider) error {
	if !isKubernetesProfile(profile) {
		return nil
	}
	return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile.Name() + ": issued only by signing a CSR with the tenant's Kubernetes CA, never on the keypair path"}
}

// checkKubernetesIssuer refuses a Kubernetes issuance unless it is signed by
// a Kubernetes CA of the issuing tenant, and returns that CA's role. The
// caller signs with the Kubernetes CA's key (SignOptions.Signer) under its
// certificate (SignOptions.IssuerCert), and that certificate:
//
//   - is a CA allowed to sign certificates, whose key is the signer's and
//     whose subject names the issuing tenant as its one OU;
//   - was issued by this CA's issuing certificate (not the issuing
//     certificate itself), is within its validity, is not revoked, and is
//     recorded in this CA's store as issued to the issuing tenant;
//   - carries one Kubernetes CA role (kubernetesCARoleOf).
//
// The CA's own key, which signs for every tenant, never issues a Kubernetes
// certificate: a cluster trusts only its own Kubernetes CAs
// (docs/kubernetes-pki), and a certificate the shared key signed would reach
// every cluster that trusted the shared CA.
func checkKubernetesIssuer(profile string, request *CertificateRequest) (kubernetesCARole, error) {
	if request == nil || request.issuingTenant == "" {
		return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": no issuing tenant"}
	}
	if request.issuingSigner == nil || request.issuingCert == nil {
		return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": the CA's own key never issues; sign with the tenant's cluster CA"}
	}
	issuer := request.issuingCert
	name := strconv.Quote(issuer.Subject.CommonName)
	if !issuer.BasicConstraintsValid || !issuer.IsCA || issuer.KeyUsage&x509.KeyUsageCertSign == 0 {
		return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " is not a CA allowed to sign certificates"}
	}
	signerKey, comparable := request.issuingSigner.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !comparable || !signerKey.Equal(issuer.PublicKey) {
		return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": the signer's key is not the key of issuer " + name}
	}
	if len(issuer.Subject.OrganizationalUnit) != 1 || issuer.Subject.OrganizationalUnit[0] != request.issuingTenant {
		return 0, &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " does not name the issuing tenant as its one OU"}
	}
	if err := checkKubernetesIssuerRecord(profile, name, request); err != nil {
		return 0, err
	}
	return kubernetesCARoleOf(profile, issuer)
}

// checkKubernetesIssuerRecord checks the signing certificate against the CA it
// is issued through: issued by the CA's issuing certificate, within its
// validity, not revoked, and recorded as issued to the issuing tenant. A
// caller-made CA certificate with the tenant's OU fails it, and so does a
// Kubernetes CA of another tenant. When the issuing code authorized a tenant
// CA (SignOptions.KubernetesTenantCA), the signing certificate must instead
// be issued by that tenant CA, which must name the issuing tenant; it is
// still checked for validity and revocation.
func checkKubernetesIssuerRecord(profile, name string, request *CertificateRequest) error {
	ca, issuer := request.issuingCA, request.issuingCert
	if ca == nil {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": no CA to check issuer " + name + " against"}
	}
	tenantCA := request.KubernetesTenantCA
	if tenantCA != nil {
		if err := checkKubernetesTenantCA(profile, request.issuingTenant, tenantCA); err != nil {
			return err
		}
		if issuer.Equal(tenantCA) || issuer.CheckSignatureFrom(tenantCA) != nil {
			return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " was not issued by the tenant CA"}
		}
	} else {
		ca.mu.RLock()
		parent := ca.getIssuingCertificate()
		ca.mu.RUnlock()
		if parent == nil || issuer.Equal(parent) || issuer.CheckSignatureFrom(parent) != nil {
			return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " was not issued by this CA"}
		}
	}
	if now := time.Now(); now.Before(issuer.NotBefore) || now.After(issuer.NotAfter) {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " is outside its validity"}
	}
	revoked, err := ca.IsRevoked(issuer.SerialNumber)
	if err != nil {
		return &errs.Joined{Lead: ErrKubernetesIssuer, Detail: profile + ": revocation of issuer " + name, Cause: err}
	}
	if revoked {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " is revoked"}
	}
	if tenantCA != nil {
		// The tenant CA, not this CA, issued the issuer: its tenant is the
		// tenant CA's, checked above, and the issuer's own OU, checked by
		// checkKubernetesIssuer.
		return nil
	}
	tenant, err := ca.CertificateTenant(context.Background(), issuer.SerialNumber)
	if err != nil {
		return &errs.Joined{Lead: ErrKubernetesIssuer, Detail: profile + ": tenant of issuer " + name, Cause: err}
	}
	if tenant != request.issuingTenant {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": issuer " + name + " was not issued to the issuing tenant"}
	}
	return nil
}

// checkKubernetesTenantCA checks the tenant CA the issuing code authorized
// as the parent of tenant's Kubernetes CAs (SignOptions.KubernetesTenantCA):
// a CA allowed to sign certificates, within its validity, naming tenant as
// its one OU and carrying no Kubernetes CA role of its own.
func checkKubernetesTenantCA(profile, tenant string, tenantCA *x509.Certificate) error {
	name := strconv.Quote(tenantCA.Subject.CommonName)
	if !tenantCA.BasicConstraintsValid || !tenantCA.IsCA || tenantCA.KeyUsage&x509.KeyUsageCertSign == 0 {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": tenant CA " + name + " is not a CA allowed to sign certificates"}
	}
	if tenant == "" || len(tenantCA.Subject.OrganizationalUnit) != 1 || tenantCA.Subject.OrganizationalUnit[0] != tenant {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": tenant CA " + name + " does not name the issuing tenant as its one OU"}
	}
	if now := time.Now(); now.Before(tenantCA.NotBefore) || now.After(tenantCA.NotAfter) {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": tenant CA " + name + " is outside its validity"}
	}
	if hasKubernetesCARole(tenantCA) {
		return &errs.Detail{Err: ErrKubernetesIssuer, Detail: profile + ": tenant CA " + name + " is itself a Kubernetes CA"}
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
//   - Issuer: a cluster or front-proxy CA of the issuing tenant, never the
//     CA's own key and never a serving CA (checkKubernetesIssuer,
//     checkKubernetesRole, ErrKubernetesIssuer). The issuer must have been
//     issued by this CA for the request's tenant, be unexpired and
//     unrevoked, and carry its role as a certificate policy. What stops one
//     tenant's certificate from authenticating to another tenant's cluster
//     is that each cluster trusts only its own cluster CA, and that CA
//     signs for its tenant only (docs/kubernetes-pki).
//   - Reserved identities: a user or group in the system: or kubeadm:
//     namespace (IsKubernetesReservedIdentity), and every certificate a
//     front-proxy CA issues, is refused unless the issuer grants
//     SignOptions.KubernetesReservedIdentity (ErrKubernetesReservedIdentity),
//     and lives at most kubernetesReservedMaxLifetime
//     (ErrValidityExceedsProfile): the API server checks no revocation of
//     client certificates.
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

// clusterScopedName implements clusterScopedNameProfile: the CN is a
// Kubernetes user, scoped to its cluster.
func (p *kubernetesClientProfile) clusterScopedName() {}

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
	if request == nil || request.issuingTenant == "" {
		return &errs.Detail{Err: ErrKubernetesTenantMismatch, Detail: p.name + ": no issuing tenant"}
	}
	if subject.OrganizationalUnit[0] != request.issuingTenant {
		return &errs.Detail{Err: ErrKubernetesTenantMismatch, Detail: p.name + ": OU[0] " + strconv.Quote(subject.OrganizationalUnit[0]) + " is not the issuing tenant"}
	}
	role, err := checkKubernetesIssuer(p.name, request)
	if err != nil {
		return err
	}
	if err := checkKubernetesRole(p.name, role, request.KubernetesReservedIdentity); err != nil {
		return err
	}
	reserved := role == kubernetesRoleFrontProxy
	if IsKubernetesReservedIdentity(subject.CommonName) {
		if !request.KubernetesReservedIdentity {
			return &errs.Detail{Err: ErrKubernetesReservedIdentity, Detail: p.name + ": user " + strconv.Quote(subject.CommonName)}
		}
		reserved = true
	}
	for _, g := range subject.Organization {
		if IsKubernetesReservedIdentity(g) {
			if !request.KubernetesReservedIdentity {
				return &errs.Detail{Err: ErrKubernetesReservedIdentity, Detail: p.name + ": group " + strconv.Quote(g)}
			}
			reserved = true
		}
	}
	// The API server checks no revocation of a client certificate, so a
	// privileged one is bounded by its lifetime alone.
	if lifetime := template.NotAfter.Sub(template.NotBefore); reserved && lifetime > kubernetesReservedMaxLifetime {
		return &errs.Detail{Err: ErrValidityExceedsProfile, Detail: p.name + ": a reserved identity or front-proxy client lives at most " + kubernetesReservedMaxLifetime.String() + ", requested " + lifetime.String()}
	}
	return nil
}

// ValidateCSR implements CSRValidator: the CSR may carry a CommonName (it
// is ignored) and nothing else that names an identity: no groups, no OU
// and no subject alternative name extension, whatever name types it holds.
// Other CSR extensions are not inspected: SignCSR never copies a CSR's
// extensions into the certificate (only SignOptions.ExtraExtensions reach
// it), and ValidateTemplate refuses a subject alternative name however it
// arrives.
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
	// A name type the parser does not surface (otherName, registeredID,
	// directoryName) still names an identity: the extension itself is refused.
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			return &errs.Detail{Err: ErrKubernetesCSRNamesIdentity, Detail: p.name + ": the CSR carries a subject alternative name extension"}
		}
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
//     certificates, and a client of the cluster trusts only it; keeping
//     one serving CA per cluster is the operator's (docs/kubernetes-pki).
//   - Issuer: a cluster or serving CA of the issuing tenant, never the CA's
//     own key and never a front-proxy CA (checkKubernetesIssuer,
//     checkKubernetesRole, ErrKubernetesIssuer); the issuer checks are the
//     client profile's.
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

// clusterScopedName implements clusterScopedNameProfile: a CN, when the
// issuer names one, is a node or component name scoped to its cluster.
func (p *kubernetesServingProfile) clusterScopedName() {}

// Apply implements ProfileProvider.
func (p *kubernetesServingProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.baseProfile.Apply(template, request); err != nil {
		return err
	}
	role, err := checkKubernetesIssuer(p.name, request)
	if err != nil {
		return err
	}
	if err := checkKubernetesRole(p.name, role, request.KubernetesReservedIdentity); err != nil {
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
