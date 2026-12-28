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

package appraisal

import (
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// LaunchLogFormat names the launch log the shipped LUKS key release reads: a
// MeasurementLog appraised with the TPM quote over its registers.
const LaunchLogFormat format.Name = "xkms-launch-log"

// LaunchLogEntry is the registry entry of LaunchLogFormat. A replayed launch
// log starts at an anchor holding each register's reset value, so it starts
// at boot, and Record writes every launch and policy exception into it, so
// it records policy exceptions (docs/attested-key-release/engineering.md §7
// step 9).
func LaunchLogEntry() format.Entry {
	return format.Entry{
		Name:         LaunchLogFormat,
		Class:        "tpm",
		RootPurposes: []string{string(EndorsementAKRoot), string(EndorsementEKRoot)},
		Claims: map[string]claims.Class{
			"quote":           claims.ClassMeasured,
			"pcrs":            claims.ClassMeasured,
			"security_events": claims.ClassMeasured,
		},
		Log: format.Log{StartsAtBoot: true, RecordsExceptions: true},
	}
}

// Formats returns the format registry the Appraiser was composed with, for a
// component that must judge evidence by the same formats. It is nil when
// WithFormats set none, and the endorsement kinds are then the shipped ones.
func (a *Appraiser) Formats() *format.Registry { return a.formats }
