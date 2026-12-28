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

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// The transparency.log.* handlers are the MCP server side of the transparency
// log verbs (go-xkms#1601). The service binds every call to the caller's
// tenant. Every tool gates on transparency_log:get; the service requires the
// permission of the kind an append names, which only its parameters say.

// mapTransparencyLogError converts a transparency log error into a
// *KeyOpError through the classification the other transports share.
func mapTransparencyLogError(err error, operation string) error {
	class, shown, withheld := apierrors.TransparencyLogClientError(err)
	if withheld {
		// Left unclassified: InvokeMethod logs it, ClientError hides its text.
		return &KeyOpError{Code: ErrCodeInternalError, Err: &errs.Wrapped{Msg: operation, Err: err}}
	}
	return classified(jsonRPCCodeForClass(class), &errs.Wrapped{Msg: operation, Err: shown})
}

// handleTransparencyLogAppend appends an entry under the caller's SPIFFE ID
// and answers its log and index.
func (s *Server) handleTransparencyLogAppend(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "transparency log append", mapTransparencyLogError, s.xkmsService.TransparencyLogAppend)
}

// handleTransparencyLogHead returns a log's current head and signed checkpoint.
func (s *Server) handleTransparencyLogHead(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "transparency log head", mapTransparencyLogError, s.xkmsService.TransparencyLogHead)
}

// handleTransparencyLogInclusionProof proves an entry is in a tree of the log.
func (s *Server) handleTransparencyLogInclusionProof(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "transparency log inclusion proof", mapTransparencyLogError, s.xkmsService.TransparencyLogInclusionProof)
}

// handleTransparencyLogConsistencyProof proves one tree of the log is a
// prefix of another.
func (s *Server) handleTransparencyLogConsistencyProof(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "transparency log consistency proof", mapTransparencyLogError, s.xkmsService.TransparencyLogConsistencyProof)
}
