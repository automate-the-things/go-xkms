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
// endorsement kinds ak-root and ek-root, and Android key attestation, which
// the appraiser checks itself under android-root.
func TestAttestationFormats_RegistersTPMAndDICE(t *testing.T) {
	reg, err := BuildAttestationFormats()
	require.NoError(t, err)
	assert.Equal(t, []format.Name{"android-key-attestation", "dice", "tpm"}, reg.Names())
	assert.Equal(t, []string{"ak-root", "android-root", "ek-root"}, reg.RootPurposes())
	class, ok := reg.Class("android-key-attestation")
	assert.True(t, ok)
	assert.Equal(t, "trustzone", class)
}
