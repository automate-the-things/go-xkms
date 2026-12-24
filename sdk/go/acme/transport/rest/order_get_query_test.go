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

package rest

import "testing"

// The order detail route needs the account the order belongs to: the
// server answers 400 without its account_id query.
func TestAdminRoutes_OrderGetCarriesAccountID(t *testing.T) {
	type orderReq struct {
		OrderID   uint64 `json:"orderId"`
		AccountID uint64 `json:"accountId,omitempty"`
	}
	route, ok := buildAdminRouteMap()["admin.order/get"]
	if !ok {
		t.Fatal("admin.order/get is not routed")
	}
	got := route.PathBuilder("https://ca.example.test", orderReq{OrderID: 7, AccountID: 42})
	if want := "https://ca.example.test/admin/orders/7?account_id=42"; got != want {
		t.Fatalf("order get URL = %q, want %q", got, want)
	}
}
