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

package pbconv

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// TestKeyMetadata_UsageStatsRoundTrip proves a key's usage counters and
// safety level survive the wire unchanged.
func TestKeyMetadata_UsageStatsRoundTrip(t *testing.T) {
	in := &transport.KeyMetadata{
		KeyID:     "k",
		Name:      "aead",
		Algorithm: transport.KeyAlgorithm("AES-256-GCM"),
		UsageStats: &transport.KeyUsageStats{
			Uses:             7,
			Operations:       map[string]uint64{"encrypt": 4, "decrypt": 3},
			SafetyOperations: 4,
			Bytes:            4096,
			SafetyLevel:      "warning",
			UsagePercent:     81.5,
		},
	}
	wire := KeyMetadataToProto(in)
	require.NotNil(t, wire.GetUsageStats())
	assert.Equal(t, uint64(7), wire.GetUsageStats().GetUses())
	out := KeyMetadataFromProto(wire)
	assert.Equal(t, in.UsageStats, out.UsageStats)
}

// TestKeyMetadata_NoUsageStats proves a key without usage counters carries
// none over the wire.
func TestKeyMetadata_NoUsageStats(t *testing.T) {
	wire := KeyMetadataToProto(&transport.KeyMetadata{KeyID: "k"})
	assert.Nil(t, wire.GetUsageStats())
	assert.Nil(t, KeyMetadataFromProto(wire).UsageStats)
}
