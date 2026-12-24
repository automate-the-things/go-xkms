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

// The order detail route needs the account the order belongs to: the
// server answers 400 without its account_id query.
func TestEndpointRegistry_OrderGetCarriesAccountID(t *testing.T) {
	type orderReq struct {
		OrderID   uint64 `json:"orderId"`
		AccountID uint64 `json:"accountId,omitempty"`
	}
	endpoint, ok := endpointRegistry[endpointKey("admin.order", "get")]
	if !ok {
		t.Fatal("admin.order/get is not routed")
	}
	got, err := transport.EncodeQuery(orderReq{OrderID: 7, AccountID: 42}, endpoint.Query)
	if err != nil {
		t.Fatalf("EncodeQuery: %v", err)
	}
	if want := "?account_id=42"; got != want {
		t.Fatalf("order get query = %q, want %q", got, want)
	}
}
