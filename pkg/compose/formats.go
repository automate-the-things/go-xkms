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

package compose

import (
	deviceattest01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/device-attest-01"
	"github.com/jeremyhahn/go-xkms/pkg/attestation"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// AttestationFormats is the list of evidence formats the server registers
// when it starts. A new hardware platform is one more entry here: there is no
// build tag and no init, so this list decides what a server takes.
func AttestationFormats() []format.Entry {
	var entries []format.Entry
	entries = append(entries, deviceattest01.Formats()...)
	entries = append(entries, androidKeyAttestation())
	return entries
}

// androidKeyAttestation is Android key attestation, which the appraiser
// checks itself against android-root endorsements. Its entry carries no
// verifier: it contributes its class and the root purpose that makes
// android-root an endorsement kind.
func androidKeyAttestation() format.Entry {
	return format.Entry{
		Name:         format.Name(attestation.FormatAndroidKey),
		Class:        "trustzone",
		RootPurposes: []string{string(appraisal.EndorsementAndroidRoot)},
	}
}

// BuildAttestationFormats returns the attestation format registry holding
// AttestationFormats.
func BuildAttestationFormats() (*format.Registry, error) {
	reg, err := format.NewRegistry(AttestationFormats()...)
	if err != nil {
		return nil, &FeatureBuildError{Feature: FeatureAttestationAppraisal, Err: err}
	}
	return reg, nil
}
