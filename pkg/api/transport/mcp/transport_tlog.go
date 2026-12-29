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

package mcp

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// The transparency log verbs (go-xkms#1601) over the MCP tools derived from
// the TransparencyLog RPCs.

var _ transport.TransparencyLogService = (*Transport)(nil)

// TransparencyLogAppend appends an entry under the caller's SPIFFE ID and answers its log and
// index.
func (t *Transport) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	return t.keystore().TransparencyLogAppend(ctx, req)
}

// TransparencyLogHead returns a log's current head and signed checkpoint.
func (t *Transport) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	return t.keystore().TransparencyLogHead(ctx, req)
}

// TransparencyLogInclusionProof proves an entry is in a tree of the log.
func (t *Transport) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	return t.keystore().TransparencyLogInclusionProof(ctx, req)
}

// TransparencyLogConsistencyProof proves one tree of the log is a prefix of
// another.
func (t *Transport) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	return t.keystore().TransparencyLogConsistencyProof(ctx, req)
}
