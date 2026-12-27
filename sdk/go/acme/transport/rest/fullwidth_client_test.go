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

import (
	"context"
	"math"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

const (
	beyondFloat = uint64(9007199254740993) // 2^53 + 1: no exact float64
	maxID       = uint64(math.MaxUint64)
)

// Account and order IDs are uint64: the SDK admin client over REST must
// send and read them digit for digit, with no float64 in between.
func TestAdminClient_FullWidthIDsOverREST(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.URL.RequestURI())
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/admin/accounts/9007199254740993":
			_, _ = w.Write([]byte(`{"id":9007199254740993,"status":"valid"}`))
		case "/admin/orders":
			_, _ = w.Write([]byte(`{"items":[{"id":18446744073709551615,"account_id":9007199254740993,"status":"valid"}],` +
				`"pagination":{"total":1,"page":1,"per_page":1}}`))
		case "/admin/orders/18446744073709551615":
			_, _ = w.Write([]byte(`{"id":18446744073709551615,"account_id":9007199254740993,"status":"valid"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	tr, err := NewTransport(&transport.Config{Address: server.URL, Insecure: true, TLSConfig: insecureTestTLSConfig()})
	if err != nil {
		t.Fatalf("NewTransport: %v", err)
	}
	defer tr.Close()
	client := admin.NewClient(tr)
	ctx := context.Background()

	account, err := client.Account().Get(ctx, beyondFloat)
	if err != nil {
		t.Fatalf("Account().Get: %v", err)
	}
	if uint64(account.ID) != beyondFloat {
		t.Errorf("account ID = %d, want %d", uint64(account.ID), beyondFloat)
	}

	orders, err := client.Order().List(ctx, &admin.ListOrdersRequest{AccountID: maxID})
	if err != nil {
		t.Fatalf("Order().List: %v", err)
	}
	if len(orders.Orders) != 1 {
		t.Fatalf("listed %d orders, want 1", len(orders.Orders))
	}
	if got := orders.Orders[0]; got.ID != maxID || got.AccountID != beyondFloat {
		t.Errorf("listed order = id %d account %d, want id %d account %d", got.ID, got.AccountID, maxID, beyondFloat)
	}

	order, err := admin.GetOrderForAccount(ctx, client.Order(), maxID, beyondFloat)
	if err != nil {
		t.Fatalf("Order().GetForAccount: %v", err)
	}
	if order.ID != maxID || order.AccountID != beyondFloat {
		t.Errorf("order = id %d account %d, want id %d account %d", order.ID, order.AccountID, maxID, beyondFloat)
	}

	mu.Lock()
	defer mu.Unlock()
	want := []string{
		"/admin/accounts/9007199254740993",
		"/admin/orders?account_id=18446744073709551615",
		"/admin/orders/18446744073709551615?account_id=9007199254740993",
	}
	if len(seen) != len(want) {
		t.Fatalf("server saw %q, want %q", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("request %d = %q, want %q", i, seen[i], want[i])
		}
	}
}
