// Copyright (c) 2025 Jeremy Hahn
// SPDX-License-Identifier: Apache-2.0

package endorse01

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Only the empty answer, the empty object and the bare completion of the EK
// activation carry no evidence; a payload that does not decode, or names a field the answer has
// not, is malformed evidence and never passes for an empty answer (#3265).
func TestParseEvidence_MalformedIsNeverAnEmptyAnswer(t *testing.T) {
	for _, payload := range []string{"", "  ", "{}", " { } ", `{"challengeId":"c","secret":"AAAA"}`} {
		_, present, err := ParseEvidence([]byte(payload))
		require.NoError(t, err, payload)
		assert.False(t, present, payload)
	}

	for _, payload := range []string{
		`not json`,
		`null`,
		" null\n",
		`[]`,
		`{"format": 7}`,
		`{"evidense": "AAAA", "format": "edgelock", "key": "k"}`,
		`{"format": "edgelock"}`,
		`{"challengeId":"c","secret":"AAAA","format":"edgelock"}`,
		`{"challengeId":"c","secret":"AAAA","evidense":"AAAA"}`,
	} {
		_, present, err := ParseEvidence([]byte(payload))
		require.ErrorIs(t, err, ErrMalformedEvidence, payload)
		assert.True(t, present, payload)
	}

	ev, present, err := ParseEvidence([]byte(`{"format":"edgelock","evidence":"AAAA","key":"k"}`))
	require.NoError(t, err)
	assert.True(t, present)
	assert.Equal(t, Evidence{Format: "edgelock", Evidence: "AAAA", Key: "k"}, ev)

	ev, present, err = ParseEvidence([]byte(`{"challengeId":"c","secret":"AAAA","format":"edgelock","evidence":"AAAA","key":"k"}`))
	require.NoError(t, err)
	assert.True(t, present, "evidence beside the activation's completion is read")
	assert.Equal(t, Evidence{Format: "edgelock", Evidence: "AAAA", Key: "k"}, ev)
}
