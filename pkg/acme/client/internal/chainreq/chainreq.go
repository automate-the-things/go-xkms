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

// Package chainreq carries the ACME client's full-chain certificate request
// to the client service without adding it to the public client API: package
// client registers its unexported implementation here, and only packages
// beneath pkg/acme/client can import this one.
package chainreq

import (
	"context"
	"crypto/x509"
	"errors"
)

// ErrNotRegistered is returned when no implementation of the requested
// client and request types has been registered.
var ErrNotRegistered = errors.New("chainreq: no chain request implementation registered")

var impl any

// Register installs the chain request implementation. Package client calls
// it from init.
func Register[C, R any](f func(ctx context.Context, c C, req R) ([]*x509.Certificate, error)) {
	impl = f
}

// Request runs the registered implementation: it orders a certificate and
// returns every certificate the server sent, leaf first.
func Request[C, R any](ctx context.Context, c C, req R) ([]*x509.Certificate, error) {
	f, ok := impl.(func(ctx context.Context, c C, req R) ([]*x509.Certificate, error))
	if !ok {
		return nil, ErrNotRegistered
	}
	return f(ctx, c, req)
}
