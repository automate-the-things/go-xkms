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

	"github.com/jeremyhahn/go-xkms/pkg/ca/attestext"
)

// The tp-attestationEvidence extension lives in the leaf package
// pkg/ca/attestext, so that packages pkg/ca imports build it too. These are
// its names here.

// OIDAttestationEvidence is attestext.OIDAttestationEvidence.
var OIDAttestationEvidence = attestext.OIDAttestationEvidence

// ErrInvalidAttestationEvidence is attestext.ErrInvalidAttestationEvidence.
var ErrInvalidAttestationEvidence = attestext.ErrInvalidAttestationEvidence

// AttestationEvidence is attestext.AttestationEvidence.
type AttestationEvidence = attestext.AttestationEvidence

// CreateAttestationEvidenceExtension is
// attestext.CreateAttestationEvidenceExtension.
func CreateAttestationEvidenceExtension(evidence AttestationEvidence) (pkix.Extension, error) {
	return attestext.CreateAttestationEvidenceExtension(evidence)
}

// ParseAttestationEvidenceExtension is
// attestext.ParseAttestationEvidenceExtension.
func ParseAttestationEvidenceExtension(cert *x509.Certificate) (*AttestationEvidence, bool, error) {
	return attestext.ParseAttestationEvidenceExtension(cert)
}
