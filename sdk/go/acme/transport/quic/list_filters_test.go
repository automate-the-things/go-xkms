// Copyright (c) 2025 Jeremy Hahn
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

// listFilterRequest carries the JSON names of the SDK's certificate,
// account and order list requests.
type listFilterRequest struct {
	Page      int    `json:"page,omitempty"`
	PerPage   int    `json:"per_page,omitempty"`
	AccountID uint64 `json:"account_id,omitempty"`
	Status    string `json:"status,omitempty"`
	Subject   string `json:"subject,omitempty"`
	Expires   int    `json:"expires_days,omitempty"`
}

// The admin list routes are GETs: their filters reach the server only as
// the query keys its handlers read (page, per_page, status, subject,
// account_id). adminURL is the URL the transport sends the request to.
func TestAdminURL_ListRoutesEncodeFilters(t *testing.T) {
	const base = "https://ca.example.test"
	tests := []struct {
		key  routeKey
		req  listFilterRequest
		want string
	}{
		{
			key:  routeKey{service: "admin.certificate", method: "list"},
			req:  listFilterRequest{Page: 2, PerPage: 5, Status: "revoked", Subject: "example.test"},
			want: base + "/admin/certificates?page=2&per_page=5&status=revoked&subject=example.test",
		},
		{
			key:  routeKey{service: "admin.certificate", method: "list"},
			req:  listFilterRequest{Expires: 30},
			want: base + "/admin/certificates?expires_days=30",
		},
		{
			key:  routeKey{service: "admin.account", method: "list"},
			req:  listFilterRequest{Page: 3, PerPage: 1, Status: "deactivated"},
			want: base + "/admin/accounts?page=3&per_page=1&status=deactivated",
		},
		{
			key:  routeKey{service: "admin.order", method: "list"},
			req:  listFilterRequest{PerPage: 10, AccountID: 42, Status: "valid"},
			want: base + "/admin/orders?account_id=42&per_page=10&status=valid",
		},
		{
			key:  routeKey{service: "admin.certificate", method: "list"},
			req:  listFilterRequest{},
			want: base + "/admin/certificates",
		},
	}
	routes := buildAdminRouteMap()
	for _, tt := range tests {
		route, ok := routes[tt.key]
		if !ok {
			t.Fatalf("%v is not routed", tt.key)
		}
		if got := adminURL(base, tt.key, route, tt.req); got != tt.want {
			t.Errorf("%v URL = %q, want %q", tt.key, got, tt.want)
		}
	}
}
