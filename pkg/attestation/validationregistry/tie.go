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

package validationregistry

import (
	"crypto/x509"
	"fmt"
	"slices"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
)

// MeasuredTie ties a TPM to rec by the model and firmware version that its
// endorsement-key certificate ek carries. Both must equal those of one tested
// version of rec, character for character.
//
// The caller has verified ek, and root is the class its chain showed. Only
// claims.RootHardwareRooted makes a tie; any other class is refused with
// ErrEKNotHardwareRooted. A certificate without a model or a firmware version
// is refused with ErrNoTie, and a version rec does not list with ErrNotTested.
//
// MeasuredTie does not judge whether rec is active: Check does.
func MeasuredTie(ek *x509.Certificate, root claims.RootClass, rec Record) (Tie, error) {
	if root != claims.RootHardwareRooted {
		return Tie{}, fmt.Errorf("%w: its root class is %q", ErrEKNotHardwareRooted, root)
	}
	attrs := certstore.ParseTCGAttributes(ek)
	tie := Tie{Class: claims.ClassMeasured, Model: attrs.Model, FirmwareVersion: attrs.Version}
	if err := tie.validate(); err != nil {
		return Tie{}, fmt.Errorf("endorsement-key certificate: %w", err)
	}
	tested := TestedVersion{Model: tie.Model, FirmwareVersion: tie.FirmwareVersion}
	if !slices.Contains(rec.TestedVersions, tested) {
		return Tie{}, fmt.Errorf("%w: %s certificate %q does not list model %q with firmware version %q",
			ErrNotTested, rec.Scheme, rec.CertificateNumber, tie.Model, tie.FirmwareVersion)
	}
	return tie, nil
}

// EndorsedTie ties a key's module to a certificate by the word of provider.
// It refuses a blank provider with ErrNoTie.
func EndorsedTie(provider string) (Tie, error) {
	tie := Tie{Class: claims.ClassEndorsed, Provider: provider}
	if err := tie.validate(); err != nil {
		return Tie{}, err
	}
	return tie, nil
}
