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

package dice

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// taggedProfileClaim is eat_profile as RFC 9090 tag 111 around the
// trusted-firmware OID's content octets.
var taggedProfileClaim = []byte{0xD8, 0x6F, 0x4A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x81, 0xE5, 0x41, 0x66, 0x01}

// A claim key is a bare integer on the wire: a key wrapped in a CBOR tag is
// refused like a tagged claim value, not read as the integer inside (#3268).
func TestParseClaimsSetRefusesATaggedClaimKey(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x07}, 32)
	// {1(10): h'07..07'}: the nonce key under tag 1.
	encoded := append([]byte{0xA1, 0xC1, 0x0A, 0x58, 0x20}, nonce...)
	_, err := ParseClaimsSet(encoded)
	assert.ErrorIs(t, err, ErrMalformedClaimsSet)

	// The same set with the key untagged is read.
	plain := append([]byte{0xA1, 0x0A, 0x58, 0x20}, nonce...)
	claims, err := ParseClaimsSet(plain)
	require.NoError(t, err)
	assert.Equal(t, nonce, claims.Nonce)
}

// A claims set whose eat_profile carries tag 111 is read by ParseClaimsSet,
// so MarshalClaimsSet encodes it again unchanged (#3268).
func TestMarshalClaimsSetKeepsATag111Profile(t *testing.T) {
	claims := &ClaimsSet{
		Nonce: bytes.Repeat([]byte{0x07}, 32),
		Other: map[int64][]byte{ClaimEatProfile: taggedProfileClaim},
	}
	encoded, err := MarshalClaimsSet(claims)
	require.NoError(t, err)

	parsed, err := ParseClaimsSet(encoded)
	require.NoError(t, err)
	assert.Equal(t, taggedProfileClaim, parsed.Other[ClaimEatProfile])

	again, err := MarshalClaimsSet(parsed)
	require.NoError(t, err)
	assert.Equal(t, encoded, again)

	t.Run("another tag on eat_profile", func(t *testing.T) {
		other := bytes.Clone(taggedProfileClaim)
		other[1] = 0x70 // tag 112
		_, err := MarshalClaimsSet(&ClaimsSet{Nonce: claims.Nonce, Other: map[int64][]byte{ClaimEatProfile: other}})
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
	})

	t.Run("a tag on another claim", func(t *testing.T) {
		_, err := MarshalClaimsSet(&ClaimsSet{Nonce: claims.Nonce, Other: map[int64][]byte{ClaimUeid: taggedProfileClaim}})
		assert.ErrorIs(t, err, ErrMalformedClaimsSet)
	})
}


// A claim value is checked as it is emitted: the self-described tag the
// decoder drops before it keeps a value's bytes is refused, not encoded.
func TestMarshalClaimsSetRefusesASelfDescribedClaimValue(t *testing.T) {
	selfDescribed := []byte{0xD9, 0xD9, 0xF7}
	ueid := []byte{0x47, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07}
	for name, other := range map[string]map[int64][]byte{
		"on the ueid":        {ClaimUeid: append(bytes.Clone(selfDescribed), ueid...)},
		"on the eat_profile": {ClaimEatProfile: append(bytes.Clone(selfDescribed), taggedProfileClaim...)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := MarshalClaimsSet(&ClaimsSet{Nonce: bytes.Repeat([]byte{0x07}, 32), Other: other})
			assert.ErrorIs(t, err, ErrMalformedClaimsSet)
		})
	}
}
