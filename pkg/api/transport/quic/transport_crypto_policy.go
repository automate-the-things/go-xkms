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

package quic

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// CryptoPolicyGet returns one crypto policy and its revision.
func (t *Transport) CryptoPolicyGet(ctx context.Context, req *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.CryptoPolicyClient{Do: t.doRawRequest}.CryptoPolicyGet(ctx, req)
}

// CryptoPolicySet replaces one crypto policy at the stored revision.
func (t *Transport) CryptoPolicySet(ctx context.Context, req *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return wire.CryptoPolicyClient{Do: t.doRawRequest}.CryptoPolicySet(ctx, req)
}
