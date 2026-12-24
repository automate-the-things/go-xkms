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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/jeremyhahn/go-xkms/pkg/api/apierrors"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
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

// handleCryptoPolicySet handles crypto.policy.set. Its params are decoded
// strictly: an unknown field (a misspelled "allowed" would leave an
// allow-list empty, which allows every name) is refused before the write.
func (s *Server) handleCryptoPolicySet(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	const op = "crypto policy set"
	if s.xkmsService == nil {
		return nil, mapCryptoPolicyError(xkms.ErrNotConfigured, op)
	}
	var params transport.CryptoPolicySetRequest
	if err := decodeParamsStrict(req, &params); err != nil {
		return nil, err
	}
	resp, err := s.xkmsService.CryptoPolicySet(ctx, &params)
	if err != nil {
		return nil, mapCryptoPolicyError(err, op)
	}
	return resp, nil
}

// decodeParamsStrict decodes a request's params refusing unknown fields and
// trailing data.
func decodeParamsStrict(req *JSONRPCRequest, dst interface{}) error {
	dec := json.NewDecoder(bytes.NewReader(req.Params))
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if err == nil {
		if _, terr := dec.Token(); !errors.Is(terr, io.EOF) {
			err = errors.New("trailing data after the params")
		}
	}
	if err != nil {
		return &KeyOpError{Code: ErrCodeInvalidParams, Err: &errs.Wrapped{Msg: "invalid params", Err: err}}
	}
	return nil
}
