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

package unix

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// The transparency log verbs, served by pbconv.TransparencyLogClient, shared
// by the gRPC and Unix-socket transports, once this transport holds a
// connection.

var _ transport.TransparencyLogService = (*Transport)(nil)

// transparencyLog returns the shared transparency log client over this
// transport's connection, or ErrNotConnected before it holds one.
func (t *Transport) transparencyLog() (pbconv.TransparencyLogClient, error) {
	if t.client == nil {
		return pbconv.TransparencyLogClient{}, ErrNotConnected
	}
	return pbconv.TransparencyLogClient{Client: t.client}, nil
}

// TransparencyLogAppend appends an entry under the caller's SPIFFE ID.
func (t *Transport) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	c, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return c.TransparencyLogAppend(ctx, req)
}

// TransparencyLogHead returns a log's current head and signed checkpoint.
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

// TransparencyLogConsistencyProof proves one tree of the log is a prefix of
// another.
func (t *Transport) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	c, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return c.TransparencyLogConsistencyProof(ctx, req)
}
