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

// Package otapair holds the rule every remote client keeps for an OTA image
// key pair (an ES256 key and an HSS/LMS key used together): a request for a
// pair never ends in a classical result. A server that does not know pairs
// ignores the fields it does not know and would answer with a single key or
// with one signature.
package otapair

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// classicalAlgorithm names the single key of a classical board.
	classicalAlgorithm = "ES256"

	// pairAlgorithm names a key pair. A server that does not know pairs
	// refuses it at creation and rotation, as it does every name but ES256.
	pairAlgorithm = "ECDSA-SHA256+HSS-LMS"
)

// CheckKeyRequest refuses a request that has a field of a pair and does not
// name the pair's algorithm. Only the name makes a server that does not know
// the fields refuse the request, so a client calls this before it sends one.
func CheckKeyRequest(req *transport.OTAImageKeyRequest) error {
	hasPairField := req.PostQuantumBackend != nil || req.HSSLevels != nil || req.LMSType != nil || req.LMOTSType != nil
	if hasPairField && req.Algorithm != pairAlgorithm {
		return &errs.Detail{Err: transport.ErrInvalidRequest, Detail: "the fields of an OTA image key pair need the algorithm " + pairAlgorithm}
	}
	return nil
}

// Export sends req with send and returns the answer. The answer to a request
// that names another algorithm than ES256 must name that algorithm and have
// the post-quantum public key in both forms; any other is an error.
func Export(
	ctx context.Context,
	req *transport.OTAImageKeyRequest,
	send func(context.Context, *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error),
) (*transport.OTAImagePublicKeyResponse, error) {
	if err := CheckKeyRequest(req); err != nil {
		return nil, err
	}
	resp, err := send(ctx, req)
	if err != nil {
		return nil, err
	}
	if req.Algorithm == "" || req.Algorithm == classicalAlgorithm {
		return resp, nil
	}
	if resp.Algorithm != req.Algorithm || len(resp.PostQuantumRaw) == 0 || len(resp.PostQuantumCOSEKey) == 0 {
		return nil, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the server did not export an OTA image key pair"}
	}
	return resp, nil
}

// Sign sends req with send and returns the answer. A request for the
// signatures of a pair has no field that makes a server without pairs refuse
// it, so the board's key is exported first, with export: nothing is signed
// unless the server shows that the board has a pair. The answer must then
// have both signatures; any other is an error.
func Sign(
	ctx context.Context,
	req *transport.OTAImageSignRequest,
	export func(context.Context, *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error),
	send func(context.Context, *transport.OTAImageSignRequest) (*transport.OTAImageSignResponse, error),
) (*transport.OTAImageSignResponse, error) {
	if req.PostQuantumData == nil {
		return send(ctx, req)
	}
	key := &transport.OTAImageKeyRequest{Backend: req.Backend, BoardID: req.BoardID, Algorithm: pairAlgorithm}
	if _, err := Export(ctx, key, export); err != nil {
		return nil, err
	}
	resp, err := send(ctx, req)
	if err != nil {
		return nil, err
	}
	if len(resp.Signature) == 0 || len(resp.PostQuantumSignature) == 0 {
		return nil, &errs.Detail{Err: transport.ErrInvalidResponse, Detail: "the server did not return both signatures of an OTA image key pair"}
	}
	return resp, nil
}
