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
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// FeatureAttestationFormats is the registry of the evidence and log formats
// the server accepts.
const FeatureAttestationFormats Feature = "attestation-formats"

// attestationFormats is the server's list of evidence and log formats (SPEC
// row hardware-root-endorsement, plan 2819). A new hardware platform is one
// more entry here, with no protocol or core change; there is no build tag
// and no init.
func attestationFormats() []format.Entry {
	entries := deviceattest01.FormatEntries() // tpm, dice
	return append(entries,
		appraisal.LaunchLogEntry(),
		xkms.AndroidKeyFormatEntry(),
	)
}

// BuildAttestationFormats returns a registry of the server's formats. The
// device-attest-01 challenge verifies by it, and the appraiser stores
// endorsements of the root purposes its entries declare. An entry the
// registry refuses fails the build, naming the format.
func BuildAttestationFormats() (*format.Registry, error) {
	reg := format.NewRegistry()
	for _, e := range attestationFormats() {
		if err := reg.Register(e); err != nil {
			return nil, &FeatureBuildError{Feature: FeatureAttestationFormats, Err: err}
		}
	}
	return reg, nil
}
