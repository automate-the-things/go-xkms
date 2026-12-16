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

	"github.com/jeremyhahn/go-xkms/sdk/go/acme/errors"
	"github.com/jeremyhahn/go-xkms/sdk/go/acme/transport"
)

const orderService = "admin.order"

// OrderClient provides admin order management operations.
type OrderClient interface {
	// List lists orders with optional filtering.
	List(ctx context.Context, req *ListOrdersRequest) (*ListOrdersResponse, error)

	// Get retrieves an order by ID.
	Get(ctx context.Context, orderID uint64) (*OrderInfo, error)
}

// OrderAccountClient is implemented by an OrderClient that can look an
// order up under the account it belongs to, which the server needs to find
// it. It is a separate interface so that OrderClient implementations
// written before it existed still satisfy OrderClient; the client NewClient
// returns implements both. Call it through GetOrderForAccount.
type OrderAccountClient interface {
	// GetForAccount retrieves an order by ID under its account.
	GetForAccount(ctx context.Context, orderID, accountID uint64) (*OrderInfo, error)
}

// GetOrderForAccount retrieves an order by ID under its account through c.
// It fails with an Unimplemented error when c does not implement
// OrderAccountClient.
func GetOrderForAccount(ctx context.Context, c OrderClient, orderID, accountID uint64) (*OrderInfo, error) {
	getter, ok := c.(OrderAccountClient)
	if !ok {
		return nil, errors.NewUnimplemented("admin.GetOrderForAccount",
			"the order client cannot look an order up under its account")
	}
	return getter.GetForAccount(ctx, orderID, accountID)
}

type orderClient struct {
	transport transport.Transport
}

func newOrderClient(t transport.Transport) OrderClient {
	return &orderClient{transport: t}
}

// orderIDRequest wraps an order ID for transport serialization.
type orderIDRequest struct {
	OrderID   uint64 `json:"orderId"`
	AccountID uint64 `json:"accountId,omitempty"`
}

func (c *orderClient) List(ctx context.Context, req *ListOrdersRequest) (*ListOrdersResponse, error) {
	if req == nil {
		req = &ListOrdersRequest{}
	}

	raw, err := c.transport.Request(ctx, orderService, "list", req)
	if err != nil {
		return nil, err
	}

	var orders []*OrderInfo
	var pagination *Pagination
	if err := mapListResponse(raw, "orders", &orders, &pagination); err != nil {
		return nil, err
	}

	return &ListOrdersResponse{
		Orders:     orders,
		Pagination: pagination,
	}, nil
}

func (c *orderClient) Get(ctx context.Context, orderID uint64) (*OrderInfo, error) {
	if orderID == 0 {
		return nil, errors.NewInvalidInput("admin.order.Get", "order ID cannot be zero")
	}

	return c.get(ctx, &orderIDRequest{OrderID: orderID})
}

func (c *orderClient) GetForAccount(ctx context.Context, orderID, accountID uint64) (*OrderInfo, error) {
	if orderID == 0 {
		return nil, errors.NewInvalidInput("admin.order.GetForAccount", "order ID cannot be zero")
	}
	if accountID == 0 {
		return nil, errors.NewInvalidInput("admin.order.GetForAccount", "account ID cannot be zero")
	}
	return c.get(ctx, &orderIDRequest{OrderID: orderID, AccountID: accountID})
}

func (c *orderClient) get(ctx context.Context, req *orderIDRequest) (*OrderInfo, error) {
	raw, err := c.transport.Request(ctx, orderService, "get", req)
	if err != nil {
		if errors.IsNotFound(err) {
			notFound := NewOrderNotFound("admin.order.Get", "order not found")
			notFound.Err = err
			return nil, notFound
		}
		return nil, err
	}

	var result OrderInfo
	if err := mapResponse(raw, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
