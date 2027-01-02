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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
)

// The server registers its attestation formats at start from one list:
// every shipped evidence and log format, and the root purposes their
// endorsements may carry (SPEC hardware-root-endorsement).
func TestBuildAttestationFormats(t *testing.T) {
	reg, err := BuildAttestationFormats()
	require.NoError(t, err)

	assert.Equal(t, []format.Name{"android-key-attestation", "dice", "tpm", "xkms-launch-log"}, reg.Names())
	assert.Equal(t, []string{"ak-root", "android-root", "ek-root"}, reg.RootPurposes())

	// The DICE format's platform class is trustzone, whatever its wire name
	// (docs/attested-key-release/engineering.md section 2, #3491).
	for name, want := range map[format.Name]string{"dice": "trustzone", "tpm": "tpm"} {
		class, ok := reg.Class(name)
		require.True(t, ok)
		assert.Equal(t, want, class)
	}

	// A Releaser may be given this registry: no format a device enrols with
	// is a release target of attested key release.
	for _, name := range reg.Names() {
		entry, err := reg.Lookup(name)
		require.NoError(t, err)
		assert.False(t, entry.ReleaseTarget, name)
	}

	launch := appraisal.LaunchLogEntry().Name
	assert.True(t, reg.StartsAtBoot(launch), "the launch log starts at boot")
	assert.True(t, reg.RecordsExceptions(launch), "the launch log records exceptions")

	// Each build is its own registry: a format registered on one does not
	// reach the next.
	again, err := BuildAttestationFormats()
	require.NoError(t, err)
	require.NoError(t, reg.Register(format.Entry{
		Name:         "test-tee",
		Class:        "test",
		RootPurposes: []string{"test-root"},
		Claims:       appraisal.LaunchLogEntry().Claims,
	}))
	assert.NotContains(t, again.Names(), format.Name("test-tee"))
}
