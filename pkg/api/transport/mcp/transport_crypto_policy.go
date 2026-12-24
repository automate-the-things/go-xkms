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

package mcp

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// CryptoPolicyGet returns one crypto policy and its revision.
func (t *Transport) CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if !t.IsConnected() {
		return nil, ErrNotConnected
	}
	var result transport.CryptoPolicy
	if err := t.rpcCall(ctx, "crypto.policy.get", req, &result); err != nil {
		return nil, err
	}
	return &result, nil
}

// CryptoPolicySet replaces one crypto policy at the stored revision.
func (t *Transport) CryptoPolicySet(ctx context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if !t.IsConnected() {
		return nil, ErrNotConnected
	}
	var result transport.CryptoPolicy
	if err := t.rpcCall(ctx, "crypto.policy.set", req, &result); err != nil {
		return nil, err
	}
	return &result, nil
}
