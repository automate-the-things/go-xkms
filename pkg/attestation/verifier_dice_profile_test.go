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

package attestation

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/dice"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// tfwStatementTagID is the image's CoSWID tag-id, a 16-byte UUID.
var tfwStatementTagID = bytes.Repeat([]byte{0x5A}, 16)

// tfwStatementFiles are the image's three layers as CoSWID file-entries.
func tfwStatementFiles() []any {
	file := func(name string, seed byte) map[int64]any {
		return map[int64]any{7: []any{1, bytes.Repeat([]byte{seed}, 32)}, 24: name}
	}
	return []any{file("boot", 0x11), file("fw", 0x22), file("app", 0x33)}
}

// tfwStatementOther is a trusted-firmware profile claims set's claims beside
// the nonce (docs/dice-device-identity/eat-profile.md §5).
func tfwStatementOther(t *testing.T) map[int64][]byte {
	t.Helper()
	coswid := mustCBOR(t, map[int64]any{
		0:  tfwStatementTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		3:  map[int64]any{17: tfwStatementFiles()},
		12: 0,
	})
	return map[int64][]byte{
		dice.ClaimUeid:         mustCBOR(t, []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}),
		dice.ClaimOemid:        mustCBOR(t, 29377),
		dice.ClaimHwmodel:      mustCBOR(t, []byte{0x00, 0x0C, 0x04}),
		dice.ClaimEatProfile:   []byte{0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01},
		dice.ClaimMeasurements: mustCBOR(t, []any{[]any{258, coswid}}),
	}
}

// tfwStatementReference is the image's reference CoSWID payload tag.
func tfwStatementReference(t *testing.T) refvalue.SoftwareTag {
	t.Helper()
	tag, err := refvalue.SoftwareTagFromCoSWID(mustCBOR(t, map[int64]any{
		0:  tfwStatementTagID,
		1:  "tfw",
		2:  map[int64]any{31: "tfw", 33: 1},
		6:  map[int64]any{17: tfwStatementFiles()},
		12: 0,
	}))
	require.NoError(t, err)
	return tag
}

// An anchored DICE statement naming the trusted-firmware profile is read by
// the profile's rules and appraised against the caller's references, as
// dice.Verify reads it (#3268).
func TestVerifyReadsTheTrustedFirmwareProfile(t *testing.T) {
	t.Run("appraised against the image's reference", func(t *testing.T) {
		stmt := claimsStatement(t, tfwStatementOther(t))
		opts := &VerifyOptions{DICELayerReferences: []refvalue.SoftwareTag{tfwStatementReference(t)}}
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, opts)
		require.NoError(t, err)
		assert.True(t, result.Valid)
		assert.Nil(t, result.DICEClaimsV2)
		require.NotNil(t, result.DICEClaimsTrustedFirmware)
		assert.Len(t, result.DICEClaimsTrustedFirmware.Measurements.Layers, 3)
	})

	t.Run("no reference for the image", func(t *testing.T) {
		stmt := claimsStatement(t, tfwStatementOther(t))
		result, err := NewVerifier(stmt.CertificateChain).Verify(stmt, &VerifyOptions{})
		assert.ErrorIs(t, err, dice.ErrLayerReferenceNotFound)
		require.NotNil(t, result)
		assert.False(t, result.Valid)
		assert.Nil(t, result.DICEClaimsTrustedFirmware)
	})
}
