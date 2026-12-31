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

package ca

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// ProfileNameDocumentSigning is the registry name of the document-signing
// profile.
const ProfileNameDocumentSigning = "document-signing"

const (
	// documentSigningDefaultLifetime is the lifetime of a document-signing
	// certificate whose request names none.
	documentSigningDefaultLifetime = 365 * 24 * time.Hour

	// documentSigningMaxLifetime is the longest lifetime the profile issues,
	// the same 460 days as the code-signing profile.
	documentSigningMaxLifetime = 460 * 24 * time.Hour
)

// ErrNotDocumentSigning is returned by VerifyDocumentSigningChain for a
// certificate, or a chain, that is not valid for signing documents.
var ErrNotDocumentSigning = errors.New("ca: certificate is not valid for document signing")

// oidKPDocumentSigning is id-kp-documentSigning, RFC 9336 section 3.
// crypto/x509 has no constant for it, so it is written to and read from
// UnknownExtKeyUsage.
var oidKPDocumentSigning = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 36}

// documentSigningExtensionChecks maps each extension a document-signing CSR
// may not request freely to its check. Extensions absent from the map are not
// copied from a CSR onto a certificate, so they need no check.
var documentSigningExtensionChecks = map[string]func(profile string, value []byte) error{
	oidSubjectAltNameExt.String():   refuseRequestedSubjectAltName,
	oidBasicConstraintsExt.String(): checkRequestedBasicConstraints,
	oidKeyUsageExt.String():         checkRequestedKeyUsage,
	oidExtKeyUsageExt.String():      checkRequestedDocumentSigningUsage,
}

// documentSigningProfile issues document-signing certificates under a
// constrained request policy.
type documentSigningProfile struct {
	baseProfile
}

// NewDocumentSigningProfile creates the profile for certificates whose key
// signs documents.
//
//   - Key usage: digitalSignature.
//   - Extended key usage: id-kp-documentSigning (RFC 9336) and no other.
//   - Not a CA: basic constraints asserted with cA false.
//   - Subject: exactly one common name, and no subject alternative names. The
//     issued certificate adds the tenant as its only organizational unit.
//   - Lifetime: 365 days by default, 460 days at most.
//
// A request is validated, never reshaped: one whose subject carries any other
// attribute, which requests subject alternative names or a CA certificate, or
// which requests a key usage or extended key usage beyond the profile's, is
// refused with its own error, as is a lifetime above the maximum.
func NewDocumentSigningProfile() ProfileProvider {
	return &documentSigningProfile{
		baseProfile: baseProfile{
			name:                  ProfileNameDocumentSigning,
			keyUsage:              x509.KeyUsageDigitalSignature,
			unknownExtKeyUsage:    []asn1.ObjectIdentifier{oidKPDocumentSigning},
			defaultValidity:       int(documentSigningDefaultLifetime / (24 * time.Hour)),
			basicConstraintsValid: true,
		},
	}
}

// DefaultLifetime implements LifetimeBoundedProfile.
func (p *documentSigningProfile) DefaultLifetime() time.Duration {
	return documentSigningDefaultLifetime
}

// MaxLifetime implements LifetimeBoundedProfile.
func (p *documentSigningProfile) MaxLifetime() time.Duration { return documentSigningMaxLifetime }

// validateRequest implements requestValidator: a certificate request that
// asks for a CA, for a name other than its common name, or for a usage or an
// extension the profile sets otherwise, is refused before any key is
// generated for it.
func (p *documentSigningProfile) validateRequest(request *CertificateRequest) error {
	if request.IsCA || request.MaxPathLen > 0 || request.MaxPathLenZero {
		return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the request asks for a CA certificate"}
	}
	if request.Subject != (Subject{CommonName: request.Subject.CommonName}) {
		return &errs.Detail{Err: ErrSubjectNotCommonNameOnly, Detail: p.name + ": the subject must be a single common name"}
	}
	if sans := request.SANS; sans != nil &&
		(len(sans.DNS)+len(sans.IPs)+len(sans.Email)+len(sans.URIs) > 0 || sans.HardwareModuleName != nil) {
		return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: p.name + ": the request asks for subject alternative names"}
	}
	if request.KeyUsage != 0 && request.KeyUsage != x509.KeyUsageDigitalSignature {
		return &errs.Detail{Err: ErrKeyUsageNotPermitted, Detail: p.name + ": only digitalSignature may be requested"}
	}
	if len(request.ExtKeyUsage) > 0 {
		return &errs.Detail{Err: ErrExtKeyUsageNotPermitted, Detail: p.name + ": only documentSigning may be requested"}
	}
	return p.refuseCallerExtensions(request.ExtraExtensions)
}

// ValidateCSR implements CSRValidator.
func (p *documentSigningProfile) ValidateCSR(csr *x509.CertificateRequest) error {
	if err := checkCommonNameOnly(p.name, csr.RawSubject, csr.Subject, false); err != nil {
		return err
	}
	for _, ext := range csr.Extensions {
		if check, ok := documentSigningExtensionChecks[ext.Id.String()]; ok {
			if err := check(p.name, ext.Value); err != nil {
				return err
			}
		}
	}
	return nil
}

// ValidateTemplate implements TemplateValidator. It holds the issued
// certificate to the same subject and name rules as the request, so names and
// extensions the issuing caller adds are refused too. The one attribute the
// issued subject adds is the tenant's organizational unit (StampTenant).
func (p *documentSigningProfile) ValidateTemplate(template *x509.Certificate) error {
	if err := checkCommonNameOnly(p.name, template.RawSubject, template.Subject, true); err != nil {
		return err
	}
	names := len(template.DNSNames) + len(template.EmailAddresses) + len(template.IPAddresses) + len(template.URIs)
	if names > 0 {
		return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: p.name + ": the certificate carries subject alternative names"}
	}
	if template.IsCA {
		return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the certificate asserts cA"}
	}
	return p.refuseCallerExtensions(template.ExtraExtensions)
}

// refuseCallerExtensions refuses a subjectAltName and every extension that
// would take the place of one the profile sets: the encoder writes a supplied
// extension instead of the one it derives from the template.
func (p *documentSigningProfile) refuseCallerExtensions(extensions []pkix.Extension) error {
	for _, ext := range extensions {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			return &errs.Detail{Err: ErrSubjectAltNameNotPermitted, Detail: p.name + ": the certificate carries a subjectAltName extension"}
		}
		if hasUnknownEKU(profileOwnedExtensions, ext.Id) {
			return &errs.Detail{Err: ErrProfileExtensionOverride, Detail: p.name + ": extension " + ext.Id.String()}
		}
	}
	return nil
}

// checkRequestedDocumentSigningUsage refuses a requested extended key usage
// other than documentSigning alone.
func checkRequestedDocumentSigningUsage(profile string, value []byte) error {
	var purposes []asn1.ObjectIdentifier
	if rest, err := asn1.Unmarshal(value, &purposes); err != nil || len(rest) > 0 {
		return &errs.Detail{Err: ErrExtKeyUsageNotPermitted, Detail: profile + ": the requested extended key usage does not decode"}
	}
	if len(purposes) != 1 || !purposes[0].Equal(oidKPDocumentSigning) {
		return &errs.Detail{Err: ErrExtKeyUsageNotPermitted, Detail: profile + ": only documentSigning may be requested"}
	}
	return nil
}

// VerifyDocumentSigningChain verifies that cert is valid now for signing
// documents under roots, and returns the chains that are.
//
// The certificate must chain to one of roots, must not be a CA, and must
// carry the digitalSignature key usage and the id-kp-documentSigning extended
// key usage (RFC 9336). A certificate above it that restricts its extended
// key usages must permit id-kp-documentSigning or any usage. crypto/x509
// does not judge a usage it has no constant for, so VerifyChain and
// VerifyWithOptions cannot require this one.
//
// The system roots are never consulted. Revocation is not checked.
//
// Returns:
//   - ErrInvalidCertificate if cert is nil
//   - ErrRootNotFound if roots is nil or empty
//   - ErrNotDocumentSigning if cert, or every chain to a root, is not valid
//     for document signing
//   - ErrCertificateExpired or ErrCertificateNotYetValid if cert is outside
//     its validity
//   - a VerificationError if no chain to roots verifies
//   - ErrWeakSignatureAlgorithmDetail if a certificate in a verified chain is
//     signed with a weak algorithm (see VerifyChainAlgorithms)
//
// Thread-safe: Yes (pure function)
func VerifyDocumentSigningChain(
	cert *x509.Certificate,
	intermediates []*x509.Certificate,
	roots *x509.CertPool,
) ([][]*x509.Certificate, error) {
	if cert == nil {
		return nil, ErrInvalidCertificate
	}
	if roots == nil || roots.Equal(x509.NewCertPool()) {
		return nil, ErrRootNotFound
	}
	if err := checkDocumentSigningLeaf(cert); err != nil {
		return nil, err
	}
	// An empty KeyUsages would make crypto/x509 require serverAuth.
	chains, err := VerifyWithOptions(cert, &VerifyOptions{
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		Intermediates: intermediates,
		Roots:         roots,
	})
	if err != nil {
		return nil, err
	}
	var permitted [][]*x509.Certificate
	for _, chain := range chains {
		if issuersPermitDocumentSigning(chain[1:]) {
			permitted = append(permitted, chain)
		}
	}
	if len(permitted) == 0 {
		return nil, &errs.Detail{Err: ErrNotDocumentSigning, Detail: "an issuing certificate does not permit the documentSigning extended key usage"}
	}
	return permitted, nil
}

// checkDocumentSigningLeaf returns nil when cert is an end-entity certificate
// carrying the usages of a document-signing certificate.
func checkDocumentSigningLeaf(cert *x509.Certificate) error {
	if !hasUnknownEKU(cert.UnknownExtKeyUsage, oidKPDocumentSigning) {
		return &errs.Detail{Err: ErrNotDocumentSigning, Detail: "no documentSigning extended key usage"}
	}
	if cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return &errs.Detail{Err: ErrNotDocumentSigning, Detail: "no digitalSignature key usage"}
	}
	if cert.IsCA {
		return &errs.Detail{Err: ErrNotDocumentSigning, Detail: "the certificate is a CA certificate"}
	}
	return nil
}

// issuersPermitDocumentSigning reports whether every certificate in issuers
// either leaves its extended key usages unrestricted or permits
// documentSigning or any usage.
func issuersPermitDocumentSigning(issuers []*x509.Certificate) bool {
	for _, issuer := range issuers {
		if len(issuer.ExtKeyUsage)+len(issuer.UnknownExtKeyUsage) == 0 {
			continue
		}
		if !hasUnknownEKU(issuer.UnknownExtKeyUsage, oidKPDocumentSigning) && !slices.Contains(issuer.ExtKeyUsage, x509.ExtKeyUsageAny) {
			return false
		}
	}
	return true
}
