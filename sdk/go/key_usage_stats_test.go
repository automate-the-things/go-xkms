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

package xkms

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// TestKeyUsageStats_Alias proves the SDK's KeyUsageStats is the transport
// type KeyMetadata carries.
func TestKeyUsageStats_Alias(t *testing.T) {
	stats := &KeyUsageStats{Uses: 3, Operations: map[string]uint64{"sign": 3}, SafetyLevel: "ok"}
	viaTransport := func(s *transport.KeyUsageStats) *transport.KeyUsageStats { return s }(stats)
	md := KeyMetadata{KeyID: "k", UsageStats: viaTransport}
	assert.Same(t, stats, md.UsageStats)
	assert.Equal(t, uint64(3), md.UsageStats.Operations["sign"])
}
