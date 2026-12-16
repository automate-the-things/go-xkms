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

package unix

import (
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

// The admin list routes are GETs: their filters reach the server only as
// the query keys its handlers read.
func TestEndpointRegistry_ListRoutesEncodeFilters(t *testing.T) {
	type listReq struct {
		Page      int    `json:"page,omitempty"`
		PerPage   int    `json:"per_page,omitempty"`
		AccountID uint64 `json:"account_id,omitempty"`
		Status    string `json:"status,omitempty"`
		Subject   string `json:"subject,omitempty"`
		Expires   int    `json:"expires_days,omitempty"`
	}
	tests := []struct {
		service string
		req     listReq
		want    string
	}{
		{"admin.certificate", listReq{Page: 2, PerPage: 5, Status: "revoked", Subject: "example.test"}, "?page=2&per_page=5&status=revoked&subject=example.test"},
		{"admin.certificate", listReq{Expires: 30}, "?expires_days=30"},
		{"admin.account", listReq{Page: 3, PerPage: 1, Status: "deactivated"}, "?page=3&per_page=1&status=deactivated"},
		{"admin.order", listReq{PerPage: 10, AccountID: 42, Status: "valid"}, "?account_id=42&per_page=10&status=valid"},
	}
	for _, tt := range tests {
		endpoint, ok := endpointRegistry[endpointKey(tt.service, "list")]
		if !ok {
			t.Fatalf("%s/list is not routed", tt.service)
		}
		got, err := transport.EncodeQuery(tt.req, endpoint.Query)
		if err != nil {
			t.Fatalf("%s/list EncodeQuery: %v", tt.service, err)
		}
		if got != tt.want {
			t.Errorf("%s/list query = %q, want %q", tt.service, got, tt.want)
		}
	}
}
