// Copyright (c) 2026 Jeremy Hahn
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

// A CA under an offline root (SPEC row ca-continuity) is administered on
// the server that holds it; a USB device holds no CA, so neither call is
// available over USB.

// OfflineSigningRequests is not available over USB.
func (t *Transport) OfflineSigningRequests(_ context.Context, _ *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	return nil, ErrNotSupported
}

// ImportIssuedCA is not available over USB.
func (t *Transport) ImportIssuedCA(_ context.Context, _ *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	return nil, ErrNotSupported
}
