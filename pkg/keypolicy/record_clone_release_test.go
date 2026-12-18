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

package keypolicy

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRecordClone_ReleaseIsDeepCopied pins that a clone's release condition
// shares nothing with the original: mutating the clone's lists, digests or
// fields leaves the original's condition as it was.
func TestRecordClone_ReleaseIsDeepCopied(t *testing.T) {
	orig := &Record{Policy: &Policy{Release: &ReleaseCondition{
		PlatformClasses:       []string{"sev-snp"},
		ReferenceValues:       []string{"golden"},
		LaunchMeasurements:    []LaunchMeasurement{{Name: "kernel", Digest: []byte{1, 2, 3}}},
		MaxEvidenceAgeSeconds: EvidenceAgeSeconds(60),
		MinRootClass:          "virtual",
		VTPMBoundaries:        []string{"in-guest-svsm"},
	}}}

	c := orig.Clone()
	require.NotNil(t, c.Policy)
	require.NotNil(t, c.Policy.Release)
	assert.Equal(t, orig.Policy.Release, c.Policy.Release)

	c.Policy.Release.PlatformClasses[0] = "tdx"
	c.Policy.Release.ReferenceValues[0] = "other"
	c.Policy.Release.LaunchMeasurements[0].Name = "initrd"
	c.Policy.Release.LaunchMeasurements[0].Digest[0] = 9
	*c.Policy.Release.MaxEvidenceAgeSeconds = 5
	c.Policy.Release.VTPMBoundaries[0] = "hypervisor"

	r := orig.Policy.Release
	assert.Equal(t, []string{"sev-snp"}, r.PlatformClasses)
	assert.Equal(t, []string{"golden"}, r.ReferenceValues)
	assert.Equal(t, []LaunchMeasurement{{Name: "kernel", Digest: []byte{1, 2, 3}}}, r.LaunchMeasurements)
	assert.Equal(t, int64(60), *r.MaxEvidenceAgeSeconds)
	assert.Equal(t, []string{"in-guest-svsm"}, r.VTPMBoundaries)
}
