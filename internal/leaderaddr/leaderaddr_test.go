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

package leaderaddr_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/leaderaddr"
)

func TestBaseURL(t *testing.T) {
	for _, tt := range []struct{ name, base, addr, want string }{
		{"https", "https://follower:8443", "10.0.0.5:9443", "https://10.0.0.5:9443"},
		{"http", "http://follower:8080", "10.0.0.5:9443", "http://10.0.0.5:9443"},
		{"base path is the follower's own", "https://follower:8443/proxy", "leader:9443", "https://leader:9443"},
		{"IPv6", "https://follower:8443", "[::1]:9443", "https://[::1]:9443"},
		{"URL", "https://follower:8443", "https://10.0.0.5:9443", ""},
		{"no port", "https://follower:8443", "10.0.0.5", ""},
		{"empty port", "https://follower:8443", "10.0.0.5:", ""},
		{"empty host", "https://follower:8443", ":9443", ""},
		{"base is no URL", "://", "10.0.0.5:9443", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := leaderaddr.BaseURL(tt.base, tt.addr)
			require.Equal(t, tt.want, got)
			if tt.want == "" {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
		})
	}
}
