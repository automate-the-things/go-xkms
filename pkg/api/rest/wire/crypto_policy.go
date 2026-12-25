// Copyright (c) 2026 Automate The Things, LLC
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

package wire

import (
	"context"
	"net/http"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// CryptoPolicyPath is the crypto policy resource.
const CryptoPolicyPath = "/api/v1/crypto-policy"

// Compile-time check that the client serves the whole crypto-policy API.
var _ transport.CryptoPolicyService = CryptoPolicyClient{}

// CryptoPolicyClient serves transport.CryptoPolicyService over the REST
// routes. The REST and QUIC transports delegate to it with their own
// Requester.
type CryptoPolicyClient struct {
	// Do performs the requests.
	Do Requester
}

// CryptoPolicyGet returns one crypto policy and its revision.
func (c CryptoPolicyClient) CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var resp transport.CryptoPolicy
	path := withQuery(CryptoPolicyPath, map[string]string{"scope": req.Scope, "tenant": req.Tenant})
	if err := callJSON(ctx, c.Do, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// CryptoPolicySet replaces one crypto policy at the stored revision.
func (c CryptoPolicyClient) CryptoPolicySet(ctx context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	var resp transport.CryptoPolicy
	if err := callJSON(ctx, c.Do, http.MethodPut, CryptoPolicyPath, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}
