// Copyright (c) 2025 Automate The Things, LLC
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

package unix

import "testing"

// The tenant route's ID is one path segment: a "/", "?" or "#" in it
// cannot change which route the request reaches.
func TestSubstitutePathParams_TenantIDIsOnePathSegment(t *testing.T) {
	for name, req := range map[string]interface{}{
		"map": map[string]interface{}{"tenantId": "a/../b?x=1#f"},
		"struct": struct {
			TenantID string `json:"tenantId"`
		}{"a/../b?x=1#f"},
	} {
		got := substitutePathParams("/api/v1/tenants/{tenantId}/status", req)
		if want := "/api/v1/tenants/a%2F..%2Fb%3Fx=1%23f/status"; got != want {
			t.Fatalf("%s: path = %q, want %q", name, got, want)
		}
	}
}
