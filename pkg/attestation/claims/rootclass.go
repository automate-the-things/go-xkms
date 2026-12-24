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

package claims

import "strings"

// RootClass says what a TPM's keys are rooted in. A result never names a
// class the certificates do not show.
type RootClass string

// The root classes, strongest first.
const (
	// RootHardwareRooted is a TPM whose EK chains to a manufacturer root.
	RootHardwareRooted RootClass = "hardware-rooted"
	// RootPlatformRooted is a TPM whose EK chains to the endorsement
	// intermediate without the virtual TPM policy, such as a firmware TPM.
	RootPlatformRooted RootClass = "platform-rooted"
	// RootVirtual is a virtual TPM.
	RootVirtual RootClass = "virtual"
)

// rootRank orders the root classes; a higher rank is stronger.
var rootRank = map[RootClass]int{
	RootVirtual:        1,
	RootPlatformRooted: 2,
	RootHardwareRooted: 3,
}

// Valid reports whether c is an approved root class.
func (c RootClass) Valid() bool { return rootRank[c] > 0 }

// AtLeast reports whether c is a valid class no weaker than min. It is false
// when either class is not valid.
func (c RootClass) AtLeast(minimum RootClass) bool {
	return c.Valid() && minimum.Valid() && rootRank[c] >= rootRank[minimum]
}

// The virtual TPM boundaries: where the vTPM runs, so what can reach it.
const (
	BoundaryHypervisor      = "hypervisor"
	BoundaryInGuestSVSM     = "in-guest-svsm"
	BoundaryInGuestSoftware = "in-guest-software"
	// BoundaryParavisorPrefix starts a paravisor boundary; a provider name
	// that is not blank or whitespace follows it.
	BoundaryParavisorPrefix = "paravisor:"
)

// ValidVTPMBoundary reports whether b is an approved boundary.
func ValidVTPMBoundary(b string) bool {
	switch b {
	case BoundaryHypervisor, BoundaryInGuestSVSM, BoundaryInGuestSoftware:
		return true
	}
	provider, ok := strings.CutPrefix(b, BoundaryParavisorPrefix)
	return ok && strings.TrimSpace(provider) != ""
}

// The host classes: how the host of a virtual TPM protects guest memory.
const (
	HostClassNone         = "none"
	HostClassSEVSNP       = "sev-snp"
	HostClassTDX          = "tdx"
	HostClassARMTrustZone = "arm-trustzone"
)

// ValidHostClass reports whether h is an approved host class.
func ValidHostClass(h string) bool {
	switch h {
	case HostClassNone, HostClassSEVSNP, HostClassTDX, HostClassARMTrustZone:
		return true
	}
	return false
}
