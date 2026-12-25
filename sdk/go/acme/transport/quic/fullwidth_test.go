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

import (
	"encoding/json"
	"math"
	"testing"
)

// Account and order IDs are uint64: the QUIC admin routes must send and
// read them digit for digit, with no float64 in between.
func TestAdminRoutes_FullWidthIDs(t *testing.T) {
	t.Run("response keeps the IDs' digits", func(t *testing.T) {
		body := `{"items":[{"account_id":9007199254740993,"id":18446744073709551615}]}`
		decoded, err := decodeAdminJSONResponse([]byte(body), nil)
		if err != nil {
			t.Fatalf("decodeAdminJSONResponse: %v", err)
		}
		again, err := json.Marshal(decoded)
		if err != nil {
			t.Fatalf("marshal decoded response: %v", err)
		}
		if string(again) != body {
			t.Fatalf("decoded response = %s, want %s", again, body)
		}
	})

	t.Run("path and query carry the IDs' digits", func(t *testing.T) {
		type accountReq struct {
			AccountID uint64 `json:"accountId"`
		}
		key := routeKey{service: "admin.account", method: "get"}
		got := resolveAdminURL("https://ca.example.test", key, accountReq{AccountID: 9007199254740993})
		if want := "https://ca.example.test/admin/accounts/9007199254740993"; got != want {
			t.Errorf("account get URL = %q, want %q", got, want)
		}

		type orderReq struct {
			OrderID   uint64 `json:"orderId"`
			AccountID uint64 `json:"accountId"`
		}
		key = routeKey{service: "admin.order", method: "get"}
		got = resolveAdminURL("https://ca.example.test", key, orderReq{OrderID: math.MaxUint64, AccountID: 9007199254740993})
		if want := "https://ca.example.test/admin/orders/18446744073709551615?account_id=9007199254740993"; got != want {
			t.Errorf("order get URL = %q, want %q", got, want)
		}
	})
}
