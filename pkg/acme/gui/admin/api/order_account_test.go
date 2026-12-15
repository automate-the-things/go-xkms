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

package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	sdkadmin "github.com/jeremyhahn/go-xkms/sdk/go/acme/client/admin"
	sdkerrors "github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
)

// accountOrderClient records the account ID an order lookup names.
type accountOrderClient struct {
	fakeOrderClient
	gotOrderID, gotAccountID uint64
}

func (c *accountOrderClient) GetForAccount(_ context.Context, orderID, accountID uint64) (*sdkadmin.OrderInfo, error) {
	c.gotOrderID, c.gotAccountID = orderID, accountID
	return &sdkadmin.OrderInfo{ID: orderID, AccountID: accountID}, nil
}

// The order detail page names the account of the order it opened from the
// list; the lookup must carry that account rather than 0.
func TestGetOrder_CarriesAccountID(t *testing.T) {
	admin := defaultFakeAdmin()
	orders := &accountOrderClient{}
	admin.orderClient = orders
	router := newTestRouter(t, admin)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/orders/7?account_id=42", nil))

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (body %s)", rec.Code, rec.Body.String())
	}
	if orders.gotOrderID != 7 || orders.gotAccountID != 42 {
		t.Fatalf("lookup = order %d account %d, want order 7 account 42", orders.gotOrderID, orders.gotAccountID)
	}
}

func TestGetOrder_RequiresAccountID(t *testing.T) {
	router := newTestRouter(t, defaultFakeAdmin())
	for _, target := range []string{"/admin/orders/7", "/admin/orders/7?account_id=bad"} {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status = %d, want 400", target, rec.Code)
		}
	}
}


// A transport answers a missing order with a not-found error, not the
// SDK's typed OrderNotFoundError; the page must still get a 404.
func TestGetOrder_TransportNotFoundIs404(t *testing.T) {
	admin := defaultFakeAdmin()
	admin.orderClient = &fakeOrderClient{
		getFunc: func(context.Context, uint64) (*sdkadmin.OrderInfo, error) {
			return nil, sdkerrors.NewNotFound("rest.Request", "404 Not Found")
		},
	}
	router := newTestRouter(t, admin)

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/admin/orders/7?account_id=42", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (body %s)", rec.Code, rec.Body.String())
	}
}
