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
	"math/big"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// ProfileNameTLSPeer is the registry name of the tls-peer profile.
const ProfileNameTLSPeer = "tls-peer"

const (
	// tlsPeerDefaultLifetime is the lifetime of a tls-peer certificate whose
	// request names none: the client profile's default validity.
	tlsPeerDefaultLifetime = 365 * 24 * time.Hour

	// tlsPeerMaxLifetime is the longest lifetime the profile issues, on
	// every path: CSR signing refuses a longer request before anything is
	// built, and ValidateTemplate refuses a longer template, so a caller of
	// Issuer.Issue (the CLI included) cannot pass it either. 398 days is the
	// TLS certificate maximum of the CA/Browser Forum Baseline Requirements
	// §6.3.2 before ballot SC-081.
	tlsPeerMaxLifetime = 398 * 24 * time.Hour
)

// tlsPeerProfile issues one certificate that authenticates as both TLS
// server and TLS client, and is never a CA.
type tlsPeerProfile struct {
	baseProfile
}

// NewTLSPeerProfile creates the profile for a peer that both serves and dials
// mutual TLS, such as a fleet agent.
//
//   - Key usage: digitalSignature, keyEncipherment.
//   - Extended key usage: serverAuth, clientAuth.
//   - Not a CA: basic constraints asserted with cA false.
//   - Names and identity come from the request.
//   - Lifetime: the client profile's 365 days by default, 398 days at most;
//     a longer request or template is refused with ErrValidityExceedsProfile.
//
// A request for a CA certificate, in the CSR's basic constraints or in the
// certificate request (IsCA or a path length), is refused with
// ErrCARequestNotPermitted before anything is built from it.
func NewTLSPeerProfile() ProfileProvider {
	return &tlsPeerProfile{
		baseProfile: baseProfile{
			name:                  ProfileNameTLSPeer,
			keyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
			extKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			defaultValidity:       int(tlsPeerDefaultLifetime / (24 * time.Hour)),
			basicConstraintsValid: true,
		},
	}
}

// DefaultLifetime implements LifetimeBoundedProfile.
func (p *tlsPeerProfile) DefaultLifetime() time.Duration { return tlsPeerDefaultLifetime }

// MaxLifetime implements LifetimeBoundedProfile.
func (p *tlsPeerProfile) MaxLifetime() time.Duration { return tlsPeerMaxLifetime }

// Apply refuses a certificate request that asks for a CA, then applies the
// profile's usages with cA false.
func (p *tlsPeerProfile) Apply(template *x509.Certificate, request *CertificateRequest) error {
	if err := p.validateRequest(request); err != nil {
		return err
	}
	if err := p.baseProfile.Apply(template, request); err != nil {
		return err
	}
	template.IsCA = false
	template.MaxPathLen = 0
	template.MaxPathLenZero = false
	return nil
}

// validateRequest implements requestValidator: a certificate request that
// asks for a CA, by IsCA or a path length, or that carries its own basic
// constraints or extended key usage extension, is refused before any key is
// generated for it.
func (p *tlsPeerProfile) validateRequest(request *CertificateRequest) error {
	if request == nil {
		return nil
	}
	if request.IsCA || request.MaxPathLen > 0 || request.MaxPathLenZero {
		return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the request asks for a CA certificate"}
	}
	return p.refuseCallerExtensions(request.ExtraExtensions)
}

// refuseCallerExtensions refuses an extension of the caller's own that would
// take the place of one the profile sets: crypto/x509 lets a supplied
// extension replace the one it generates. ValidateTemplate applies it to the
// finished certificate and validateRequest to the request, before any key is
// generated for it.
func (p *tlsPeerProfile) refuseCallerExtensions(extensions []pkix.Extension) error {
	for _, ext := range extensions {
		if ext.Id.Equal(oidBasicConstraintsExt) {
			return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the certificate carries its own basic constraints extension"}
		}
		if ext.Id.Equal(oidExtKeyUsageExt) {
			return &errs.Detail{Err: ErrExtKeyUsageNotPermitted, Detail: p.name + ": the certificate carries its own extended key usage extension"}
		}
	}
	return nil
}

// ValidateCSR implements CSRValidator: a CSR whose basic constraints assert
// cA or carry a path length, of any value, is refused.
func (p *tlsPeerProfile) ValidateCSR(csr *x509.CertificateRequest) error {
	for _, ext := range csr.Extensions {
		if !ext.Id.Equal(oidBasicConstraintsExt) {
			continue
		}
		// The path length is decoded as a pointer so its presence is known
		// whatever value it encodes: a negative integer is invalid and still
		// a path length, so no sentinel value can stand for "absent".
		var constraints struct {
			IsCA       bool     `asn1:"optional"`
			MaxPathLen *big.Int `asn1:"optional"`
		}
		if rest, err := asn1.Unmarshal(ext.Value, &constraints); err != nil || len(rest) > 0 {
			return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the requested basic constraints do not decode"}
		}
		if constraints.IsCA || constraints.MaxPathLen != nil {
			return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the CSR requests a CA certificate"}
		}
	}
	return nil
}

// ValidateTemplate implements TemplateValidator: the finished certificate
// must not be a CA and must keep both serverAuth and clientAuth, whatever the
// issuing caller added. crypto/x509 lets a supplied extension take the place
// of the one it generates, so an extended key usage or basic constraints
// extension of the caller's own is refused.
func (p *tlsPeerProfile) ValidateTemplate(template *x509.Certificate) error {
	if template.IsCA {
		return &errs.Detail{Err: ErrCARequestNotPermitted, Detail: p.name + ": the certificate asserts cA"}
	}
	lifetime := template.NotAfter.Sub(template.NotBefore)
	if lifetime < 0 {
		return &errs.Detail{Err: ErrInvalidValidity, Detail: p.name + ": the certificate ends before it begins"}
	}
	if lifetime > tlsPeerMaxLifetime {
		return &errs.Detail{
			Err:    ErrValidityExceedsProfile,
			Detail: "profile " + p.name + " issues at most " + tlsPeerMaxLifetime.String() + ", requested " + lifetime.String(),
		}
	}
	if err := p.refuseCallerExtensions(template.ExtraExtensions); err != nil {
		return err
	}
	if !slices.Contains(template.ExtKeyUsage, x509.ExtKeyUsageServerAuth) || !slices.Contains(template.ExtKeyUsage, x509.ExtKeyUsageClientAuth) {
		return &errs.Detail{Err: ErrExtKeyUsageNotPermitted, Detail: p.name + ": the certificate must carry both serverAuth and clientAuth"}
	}
	return nil
}
