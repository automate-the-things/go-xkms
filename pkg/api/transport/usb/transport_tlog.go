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

// The transparency log (go-xkms#1601) is a tenant's log on a server; a USB
// device holds none, so its verbs are not available over USB.

var _ transport.TransparencyLogService = (*Transport)(nil)

// TransparencyLogAppend is not available over USB.
func (t *Transport) TransparencyLogAppend(_ context.Context, _ *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	return nil, ErrNotSupported
}

// TransparencyLogHead is not available over USB.
func (t *Transport) TransparencyLogHead(_ context.Context, _ *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	return nil, ErrNotSupported
}

// TransparencyLogInclusionProof is not available over USB.
func (t *Transport) TransparencyLogInclusionProof(_ context.Context, _ *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	return nil, ErrNotSupported
}

// TransparencyLogConsistencyProof is not available over USB.
func (t *Transport) TransparencyLogConsistencyProof(_ context.Context, _ *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	return nil, ErrNotSupported
}
