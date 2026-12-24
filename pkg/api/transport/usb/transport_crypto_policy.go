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

package usb

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// CryptoPolicyGet returns one crypto policy and its revision. It is not available over USB.
func (t *Transport) CryptoPolicyGet(_ context.Context, _ *transport.CryptoPolicyRequest) (*transport.CryptoPolicy, error) {
	return nil, ErrNotSupported
}

// CryptoPolicySet replaces one crypto policy at the stored revision. It is not available over USB.
func (t *Transport) CryptoPolicySet(_ context.Context, _ *transport.CryptoPolicySetRequest) (*transport.CryptoPolicy, error) {
	return nil, ErrNotSupported
}
