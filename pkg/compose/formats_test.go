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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The server registers tpm and dice, whose root purposes are the stored
// endorsement kinds ak-root and ek-root.
func TestAttestationFormats_RegistersTPMAndDICE(t *testing.T) {
	reg, err := BuildAttestationFormats()
	require.NoError(t, err)
	assert.Equal(t, []format.Name{"dice", "tpm"}, reg.Names())
	assert.Equal(t, []string{"ak-root", "ek-root"}, reg.RootPurposes())
}

// The server's DICE entry is of class trustzone, which the attested key
// release contract does not make a release target: registration does not make
// it releasable, while tpm is (#3265).
func TestAttestationFormats_DICEIsNotAReleaseTarget(t *testing.T) {
	reg, err := BuildAttestationFormats()
	require.NoError(t, err)
	dice, err := reg.Lookup("dice")
	require.NoError(t, err)
	assert.Equal(t, "trustzone", dice.Class)
	assert.False(t, dice.Release)
	tpm, err := reg.Lookup("tpm")
	require.NoError(t, err)
	assert.True(t, tpm.Release)
}
