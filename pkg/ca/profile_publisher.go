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
	"encoding/asn1"
	"errors"
	"strings"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// ProfileNamePublisher is the registry name of the publisher profile
// (docs/SPEC.md row publisher-identity).
const ProfileNamePublisher = "publisher"

// ErrPublisherName reports a publisher request or certificate that does not
// name exactly one DNS name, equal to its common name, and nothing else.
var ErrPublisherName = errors.New("ca: publisher profile requires exactly one DNS name, equal to the common name")

// generalNameTagDNS is the context-specific tag of a dNSName GeneralName, RFC 5280
// section 4.2.1.6.
const generalNameTagDNS = 2

// publisherExtensionChecks maps each extension a publisher CSR may not
// request freely to its check: the code-signing checks, with the requested
// subjectAltName held to a single dNSName.
var publisherExtensionChecks = map[string]codeSigningExtensionCheck{
	oidSubjectAltNameExt.String():   checkRequestedPublisherSubjectAltName,
	oidBasicConstraintsExt.String(): checkRequestedBasicConstraints,
	oidKeyUsageExt.String():         checkRequestedKeyUsage,
	oidExtKeyUsageExt.String():      checkRequestedExtKeyUsage,
}

// publisherProfile issues publisher certificates: a code-signing
// certificate that states its holder controlled one DNS name.
type publisherProfile struct {
	baseProfile
}

// NewPublisherProfile creates the profile for publisher certificates.
//
//   - Key usage: digitalSignature. Extended key usage: codeSigning.
//   - Not a CA: basic constraints asserted with cA false.
//   - Subject: exactly one common name, which is the publisher's DNS name.
//     The issued certificate adds the tenant as its only organizational unit.
//   - Subject alternative names: exactly one dNSName, equal to the common
//     name, and no other name of any type.
//   - Lifetime: the code-signing bounds, 365 days by default, 460 at most.
//
// The certificate states only that its holder controlled the name; whether
// that holder is a verified publisher is decided by the relying party. The
// key and signature algorithms are those of the request and of the issuing
// CA: the profile fixes neither.
func NewPublisherProfile() ProfileProvider {
	return &publisherProfile{
		baseProfile: baseProfile{
			name:                  ProfileNamePublisher,
			keyUsage:              x509.KeyUsageDigitalSignature,
			extKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning},
			defaultValidity:       int(codeSigningDefaultLifetime / (24 * time.Hour)),
			basicConstraintsValid: true,
		},
	}
}

// DefaultLifetime implements LifetimeBoundedProfile.
func (p *publisherProfile) DefaultLifetime() time.Duration { return codeSigningDefaultLifetime }

// MaxLifetime implements LifetimeBoundedProfile.
func (p *publisherProfile) MaxLifetime() time.Duration { return codeSigningMaxLifetime }

// ValidateCSR implements CSRValidator.
func (p *publisherProfile) ValidateCSR(csr *x509.CertificateRequest) error {
	if err := checkCommonNameOnly(p.name, csr.RawSubject, csr.Subject, false); err != nil {
		return err
	}
	requestsSAN := false
	for _, ext := range csr.Extensions {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			requestsSAN = true
		}
		if check, ok := publisherExtensionChecks[ext.Id.String()]; ok {
			if err := check(p.name, ext.Value); err != nil {
				return err
			}
		}
	}
	if !requestsSAN {
		return &errs.Detail{Err: ErrPublisherName, Detail: p.name + ": the CSR requests no DNS name"}
	}
	return checkPublisherNames(p.name, csr.Subject.CommonName, csr.DNSNames,
		len(csr.EmailAddresses)+len(csr.IPAddresses)+len(csr.URIs))
}

// ValidateTemplate implements TemplateValidator. It holds the issued
// certificate to the request's rules, so a name the issuing caller adds is
// refused too. The encoder writes ExtraExtensions in place of the template's
// own fields, so an extra subjectAltName, keyUsage, extendedKeyUsage or
// basicConstraints extension (a pre-sign hook's, say) would replace what the
// profile fixes: each is refused.
func (p *publisherProfile) ValidateTemplate(template *x509.Certificate) error {
	if err := checkCommonNameOnly(p.name, template.RawSubject, template.Subject, true); err != nil {
		return err
	}
	for _, ext := range template.ExtraExtensions {
		if ext.Id.Equal(oidSubjectAltNameExt) {
			return &errs.Detail{Err: ErrPublisherName, Detail: p.name + ": the certificate carries a subjectAltName extension"}
		}
		for _, owned := range profileOwnedExtensions {
			if ext.Id.Equal(owned) {
				return &errs.Detail{Err: ErrProfileExtensionOverride, Detail: p.name + ": extension " + ext.Id.String()}
			}
		}
	}
	return checkPublisherNames(p.name, template.Subject.CommonName, template.DNSNames,
		len(template.EmailAddresses)+len(template.IPAddresses)+len(template.URIs))
}

// checkPublisherNames refuses unless dnsNames is one canonical DNS name
// equal to cn and no name of another type is present.
func checkPublisherNames(profile, cn string, dnsNames []string, others int) error {
	if others > 0 {
		return &errs.Detail{Err: ErrPublisherName, Detail: profile + ": a name other than a DNS name is present"}
	}
	if len(dnsNames) != 1 {
		return &errs.Detail{Err: ErrPublisherName, Detail: profile + ": exactly one DNS name is required"}
	}
	name := dnsNames[0]
	if name != cn {
		return &errs.Detail{Err: ErrPublisherName, Detail: profile + ": the DNS name " + name + " is not the common name"}
	}
	if name == "" || strings.HasSuffix(name, ".") || strings.Contains(name, "*") || name != strings.ToLower(name) {
		return &errs.Detail{Err: ErrPublisherName, Detail: profile + ": the DNS name " + name + " is not canonical"}
	}
	return nil
}

// checkRequestedPublisherSubjectAltName refuses a requested subjectAltName
// other than exactly one dNSName. The parsed CSR drops name types it does not
// know (otherName, directoryName), so the encoded extension is read here.
func checkRequestedPublisherSubjectAltName(profile string, value []byte) error {
	var names []asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &names); err != nil || len(rest) > 0 {
		return &errs.Detail{Err: ErrPublisherName, Detail: profile + ": the requested subjectAltName does not decode"}
	}
	if len(names) != 1 || names[0].Class != asn1.ClassContextSpecific || names[0].Tag != generalNameTagDNS {
		return &errs.Detail{Err: ErrPublisherName, Detail: profile + ": the CSR must request exactly one dNSName"}
	}
	return nil
}
