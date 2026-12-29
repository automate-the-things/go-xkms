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

package rest

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest/wire"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

var _ transport.TransparencyLogService = (*Transport)(nil)

// transparencyLog returns the transparency log client (go-xkms#1601) over the
// REST routes, once the transport is connected.
func (t *Transport) transparencyLog() (wire.TransparencyLogClient, error) {
	if !t.connected {
		return wire.TransparencyLogClient{}, ErrNotConnected
	}
	return wire.TransparencyLogClient{Do: t.DoRawRequest}, nil
}

// TransparencyLogAppend appends an entry and answers its log and index.
func (t *Transport) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	c, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return c.TransparencyLogAppend(ctx, req)
}

// TransparencyLogHead returns a log's signed head.
func (t *Transport) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	c, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return c.TransparencyLogHead(ctx, req)
}

// TransparencyLogInclusionProof proves an entry is in a tree of the log.
func (t *Transport) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	c, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return c.TransparencyLogInclusionProof(ctx, req)
}

// TransparencyLogConsistencyProof proves one tree is a prefix of another.
func (t *Transport) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	c, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return c.TransparencyLogConsistencyProof(ctx, req)
}
