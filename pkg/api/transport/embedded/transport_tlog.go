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

package embedded

import (
	"context"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// The transparency log verbs (go-xkms#1601) call the in-process service,
// which binds each call to the caller's tenant and checks its permission.

var _ transport.TransparencyLogService = (*Transport)(nil)

// ErrTransparencyLogUnsupported is returned when the wrapped service does not
// serve the transparency log.
var ErrTransparencyLogUnsupported = fmt.Errorf("embedded: the service has no transparency log: %w", errors.ErrUnsupported)

// transparencyLog returns the wrapped service's transparency log.
func (t *Transport) transparencyLog() (transport.TransparencyLogServicer, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	s, ok := t.service.(transport.TransparencyLogServicer)
	if !ok {
		return nil, ErrTransparencyLogUnsupported
	}
	return s, nil
}

// TransparencyLogAppend appends an entry under the caller's SPIFFE ID and answers its log and
// index.
func (t *Transport) TransparencyLogAppend(ctx context.Context, req *transport.TransparencyLogAppendRequest) (*transport.TransparencyLogAppendResponse, error) {
	s, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return s.TransparencyLogAppend(ctx, req)
}

// TransparencyLogHead returns a log's current head and signed checkpoint.
func (t *Transport) TransparencyLogHead(ctx context.Context, req *transport.TransparencyLogHeadRequest) (*transport.TransparencyLogHeadResponse, error) {
	s, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return s.TransparencyLogHead(ctx, req)
}

// TransparencyLogInclusionProof proves an entry is in a tree of the log.
func (t *Transport) TransparencyLogInclusionProof(ctx context.Context, req *transport.TransparencyLogInclusionProofRequest) (*transport.TransparencyLogInclusionProofResponse, error) {
	s, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return s.TransparencyLogInclusionProof(ctx, req)
}

// TransparencyLogConsistencyProof proves one tree of the log is a prefix of
// another.
func (t *Transport) TransparencyLogConsistencyProof(ctx context.Context, req *transport.TransparencyLogConsistencyProofRequest) (*transport.TransparencyLogConsistencyProofResponse, error) {
	s, err := t.transparencyLog()
	if err != nil {
		return nil, err
	}
	return s.TransparencyLogConsistencyProof(ctx, req)
}
