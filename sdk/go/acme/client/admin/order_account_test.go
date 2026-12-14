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

package admin

import (
	"context"
	"encoding/json"
	"testing"
)

// The server looks an order up under its account, so the account ID the
// caller names must reach the transport beside the order ID.
func TestOrderClient_GetForAccount_SendsAccountID(t *testing.T) {
	var sent []byte
	mt := &mockTransport{
		requestFunc: func(_ context.Context, service, method string, req interface{}) (interface{}, error) {
			if service != orderService || method != "get" {
				t.Fatalf("request went to %s/%s, want %s/get", service, method, orderService)
			}
			var err error
			if sent, err = json.Marshal(req); err != nil {
				t.Fatalf("marshal request: %v", err)
			}
			return map[string]interface{}{"id": 7, "account_id": 42, "status": "valid"}, nil
		},
	}

	order, err := newOrderClient(mt).GetForAccount(context.Background(), 7, 42)
	if err != nil {
		t.Fatalf("GetForAccount: %v", err)
	}
	if order.ID != 7 {
		t.Fatalf("order ID = %d, want 7", order.ID)
	}
	if want := `{"orderId":7,"accountId":42}`; string(sent) != want {
		t.Fatalf("request = %s, want %s", sent, want)
	}
}

func TestOrderClient_GetForAccount_RefusesZeroIDs(t *testing.T) {
	c := newOrderClient(&mockTransport{})
	if _, err := c.GetForAccount(context.Background(), 7, 0); err == nil {
		t.Fatal("GetForAccount with account ID 0 succeeded, want an error")
	}
	if _, err := c.GetForAccount(context.Background(), 0, 42); err == nil {
		t.Fatal("GetForAccount with order ID 0 succeeded, want an error")
	}
}
