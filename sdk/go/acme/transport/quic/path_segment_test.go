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

package quic

import "testing"

// The tenant route's ID is one path segment: a "/", "?" or "#" in it
// cannot change which route the request reaches.
func TestResolveAdminURL_TenantIDIsOnePathSegment(t *testing.T) {
	got := resolveAdminURL("https://ca.example", routeKey{service: "admin.tenant", method: "updateStatus"},
		map[string]interface{}{"tenantId": "a/../b?x=1#f"})
	if want := "https://ca.example/api/v1/tenants/a%2F..%2Fb%3Fx=1%23f/status"; got != want {
		t.Fatalf("url = %q, want %q", got, want)
	}
}
