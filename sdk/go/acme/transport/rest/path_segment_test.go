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

package rest

import "testing"

// The tenant route's ID is one path segment: a "/", "?" or "#" in it
// cannot change which route the request reaches.
func TestAdminPathWithField_TenantIDIsOnePathSegment(t *testing.T) {
	build := adminPathWithField("/api/v1/tenants/{tenantId}/status", "tenantId")
	got := build("https://ca.example", map[string]interface{}{"tenantId": "a/../b?x=1#f"})
	if want := "https://ca.example/api/v1/tenants/a%2F..%2Fb%3Fx=1%23f/status"; got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
}

func TestAdminPathWithFields_EachValueIsOnePathSegment(t *testing.T) {
	build := adminPathWithFields("/api/v1/tenants/{tenantId}/ca/intermediates/{caId}", "tenantId", "caId")
	got := build("https://ca.example", map[string]interface{}{"tenantId": "t/1", "caId": "c?2"})
	if want := "https://ca.example/api/v1/tenants/t%2F1/ca/intermediates/c%3F2"; got != want {
		t.Fatalf("path = %q, want %q", got, want)
	}
}
