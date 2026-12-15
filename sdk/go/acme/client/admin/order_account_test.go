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
	stderrors "errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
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

	order, err := GetOrderForAccount(context.Background(), newOrderClient(mt), 7, 42)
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
	if _, err := GetOrderForAccount(context.Background(), c, 7, 0); err == nil {
		t.Fatal("GetForAccount with account ID 0 succeeded, want an error")
	}
	if _, err := GetOrderForAccount(context.Background(), c, 0, 42); err == nil {
		t.Fatal("GetForAccount with order ID 0 succeeded, want an error")
	}
}


// listGetOrderClient is an OrderClient written against the interface as
// published before the account lookup: List and Get only.
type listGetOrderClient struct{}

func (listGetOrderClient) List(context.Context, *ListOrdersRequest) (*ListOrdersResponse, error) {
	return &ListOrdersResponse{}, nil
}

func (listGetOrderClient) Get(context.Context, uint64) (*OrderInfo, error) {
	return &OrderInfo{}, nil
}

// An OrderClient implementation with only List and Get still satisfies
// OrderClient (this file does not compile otherwise), and the account
// lookup through it reports Unimplemented rather than panicking.
func TestOrderClient_ListGetImplementationStillSatisfies(t *testing.T) {
	var c OrderClient = listGetOrderClient{}
	_, err := GetOrderForAccount(context.Background(), c, 7, 42)
	if errors.Code(err) != errors.CodeUnimplemented {
		t.Fatalf("GetOrderForAccount on a List/Get client = %v, want Unimplemented", err)
	}
	if _, ok := newOrderClient(&mockTransport{}).(OrderAccountClient); !ok {
		t.Fatal("the SDK order client does not implement OrderAccountClient")
	}
}

// A transport's not-found answer to an order lookup is an
// OrderNotFoundError, which still reports IsNotFound.
func TestOrderClient_GetForAccount_NotFoundIsTyped(t *testing.T) {
	mt := &mockTransport{
		requestFunc: func(context.Context, string, string, interface{}) (interface{}, error) {
			return nil, errors.NewNotFound("rest.Request", "404 Not Found")
		},
	}
	_, err := GetOrderForAccount(context.Background(), newOrderClient(mt), 7, 42)
	var notFound *OrderNotFoundError
	if !stderrors.As(err, &notFound) {
		t.Fatalf("err = %v (%T), want *OrderNotFoundError", err, err)
	}
	if !errors.IsNotFound(err) {
		t.Fatalf("IsNotFound(%v) = false", err)
	}

	mt.requestFunc = func(context.Context, string, string, interface{}) (interface{}, error) {
		return nil, errors.NewInternal("rest.Request", "500")
	}
	_, err = GetOrderForAccount(context.Background(), newOrderClient(mt), 7, 42)
	if stderrors.As(err, &notFound) {
		t.Fatalf("an internal error became %T", notFound)
	}
}
