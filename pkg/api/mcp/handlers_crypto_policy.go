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
)

// The crypto.policy.* handlers are the MCP server side of the crypto
// policies. They gate on the crypto_policy resource (server.go), matching
// the gRPC/REST/Unix CryptoPolicy* handlers.

// mapCryptoPolicyError converts a crypto-policy error into a *KeyOpError,
// classifying it through apierrors.CryptoPolicySentinelClasses, the table
// the gRPC server shares. Anything not in that table is an internal fault.
func mapCryptoPolicyError(err error, _ string) error {
	if class, ok := apierrors.ClassOf(apierrors.CryptoPolicySentinelClasses, err); ok {
		return classified(jsonRPCCodeForClass(class), err)
	}
	return &KeyOpError{Code: ErrCodeInternalError, Err: err}
}

// handleCryptoPolicyGet handles crypto.policy.get.
func (s *Server) handleCryptoPolicyGet(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "crypto policy get", mapCryptoPolicyError, s.xkmsService.CryptoPolicyGet)
}

// handleCryptoPolicySet handles crypto.policy.set.
func (s *Server) handleCryptoPolicySet(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	return servicerCall(s, ctx, req, "crypto policy set", mapCryptoPolicyError, s.xkmsService.CryptoPolicySet)
}
