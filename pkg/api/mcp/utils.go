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

package mcp

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

// decodeParams decodes req.Params into dst, reporting a decode failure as a
// *KeyOpError carrying ErrCodeInvalidParams (-32602) rather than silently
// treating malformed JSON as an absent, all-zero-value request. Handlers
// that treat params as optional -- pagination and filter params are
// commonly omitted -- still call this rather than discarding the error, so
// a caller who sent unparsable JSON is told so instead of having it
// processed as an empty request.
func decodeParams(req *JSONRPCRequest, dst interface{}) error {
	if err := json.Unmarshal(req.Params, dst); err != nil {
		return &KeyOpError{Code: ErrCodeInvalidParams, Err: &errs.Wrapped{Msg: "invalid params", Err: err}}
	}
	return nil
}

// callerTenantID returns the tenant the authenticated caller belongs to, or
// the empty string when the request carries no identity. Every crypto handler
// forwards it to the service layer so a tenant-scoped key resolves against
// that tenant's backend, exactly as the REST transport does. Dropping it
// silently resolved every operation against the untenanted backend.
func callerTenantID(ctx context.Context) string {
	if identity := auth.GetIdentity(ctx); identity != nil {
		return identity.TenantID
	}
	return ""
}

// decodeSignature converts the loosely typed signature field carried on this
// transport's VerifyParams into raw bytes.
//
// The field is an interface{} because clients have historically sent three
// encodings: a base64 string (what encoding/json produces for a []byte), a raw
// string, and a JSON array of byte values. Accepting all three keeps those
// clients working; anything else is rejected rather than silently decoded to
// an empty signature, which would report a valid signature as invalid.
func decodeSignature(signature interface{}) ([]byte, error) {
	switch sig := signature.(type) {
	case nil:
		return nil, &KeyOpError{Code: ErrCodeInvalidParams, Err: &errs.Message{Msg: "signature is required"}}
	case []byte:
		return sig, nil
	case string:
		if decoded, err := base64.StdEncoding.DecodeString(sig); err == nil {
			return decoded, nil
		}
		return []byte(sig), nil
	case []interface{}:
		out := make([]byte, len(sig))
		for i, v := range sig {
			b, ok := v.(float64)
			if !ok {
				return nil, &KeyOpError{Code: ErrCodeInvalidParams, Err: &errs.Message{Msg: "signature array must contain only byte values"}}
			}
			out[i] = byte(b)
		}
		return out, nil
	default:
		sigJSON, err := json.Marshal(signature)
		if err != nil {
			return nil, &KeyOpError{Code: ErrCodeInvalidParams, Err: &errs.Wrapped{Msg: "unsupported signature encoding", Err: err}}
		}
		var out []byte
		if err := json.Unmarshal(sigJSON, &out); err != nil {
			return nil, &KeyOpError{Code: ErrCodeInvalidParams, Err: &errs.Wrapped{Msg: "unsupported signature encoding", Err: err}}
		}
		return out, nil
	}
}
