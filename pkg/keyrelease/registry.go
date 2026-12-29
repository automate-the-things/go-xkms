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

package keyrelease

import "github.com/jeremyhahn/go-xkms/pkg/attestation/format"

// EvidenceFormat names an evidence format the Verifier appraises, for
// example a TPM quote or a confidential VM attestation report. Its platform
// class is the one it is registered under in the format registry
// (pkg/attestation/format): the hardware classes are whatever formats are
// registered, not a fixed list.
type EvidenceFormat = format.Name

// LogFormat names a measurement log format, for example a TPM event log.
// Whether a log in it starts at boot and records every policy exception is
// what its format registry entry declares (section 7, step 9).
type LogFormat = format.Name
