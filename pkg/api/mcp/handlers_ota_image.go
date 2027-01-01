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

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// OTAImageKeyParams names a trusted-firmware board's OTA image-signing key
// for xkms.createOTAImageKey, xkms.rotateOTAImageKey and
// xkms.exportOTAImagePublicKey.
type OTAImageKeyParams struct {
	BoardID string `json:"board_id"`
	Backend string `json:"backend"`
	// Algorithm is "ES256" or empty; any other value is refused.
	Algorithm string `json:"algorithm,omitempty"`
	// The fields of a key pair, nil when the caller left them out. The service
	// refuses a request that sets one (transport.OTAImageKeyRequest).
	PostQuantumBackend *string `json:"post_quantum_backend,omitzero"`
	HSSLevels          *uint32 `json:"hss_levels,omitzero"`
	LMSType            *string `json:"lms_type,omitzero"`
	LMOTSType          *string `json:"lmots_type,omitzero"`
}

// serviceRequest returns the service's form of p.
func (p *OTAImageKeyParams) serviceRequest() *transport.OTAImageKeyRequest {
	return &transport.OTAImageKeyRequest{
		Backend:            p.Backend,
		BoardID:            p.BoardID,
		Algorithm:          p.Algorithm,
		PostQuantumBackend: p.PostQuantumBackend,
		HSSLevels:          p.HSSLevels,
		LMSType:            p.LMSType,
		LMOTSType:          p.LMOTSType,
	}
}

// OTAImageSignParams represents parameters for xkms.signOTAImage.
type OTAImageSignParams struct {
	BoardID string `json:"board_id"`
	Backend string `json:"backend"`
	Data    []byte `json:"data"`
	// DataIsDigest states that Data is already the SHA-256 digest.
	DataIsDigest bool `json:"data_is_digest,omitempty"`
	// PostQuantumData is what the HSS/LMS key of a pair signs, nil when
	// the caller left it out. The service refuses a request that sets it.
	PostQuantumData []byte `json:"post_quantum_data,omitzero"`
}

// serviceRequest returns the service's form of p.
func (p *OTAImageSignParams) serviceRequest() *transport.OTAImageSignRequest {
	return &transport.OTAImageSignRequest{
		Backend:         p.Backend,
		BoardID:         p.BoardID,
		Data:            p.Data,
		DataIsDigest:    p.DataIsDigest,
		PostQuantumData: p.PostQuantumData,
	}
}

// handleCreateOTAImageKey creates the ES256 OTA image-signing key of one
// trusted-firmware board.
func (s *Server) handleCreateOTAImageKey(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	var params OTAImageKeyParams
	if err := decodeParams(req, &params); err != nil {
		return nil, err
	}

	resp, err := s.xkmsService.CreateOTAImageKey(ctx, params.serviceRequest())
	if err != nil {
		return nil, mapKeyOpError(err)
	}

	return GenerateKeyResult{KeyID: resp.KeyID, PublicKeyPEM: resp.PublicKeyPEM}, nil
}

// handleRotateOTAImageKey creates the next version of a board's OTA
// image-signing key and makes it current; earlier versions keep verifying.
func (s *Server) handleRotateOTAImageKey(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	var params OTAImageKeyParams
	if err := decodeParams(req, &params); err != nil {
		return nil, err
	}

	resp, err := s.xkmsService.RotateOTAImageKey(ctx, params.serviceRequest())
	if err != nil {
		return nil, mapKeyOpError(err)
	}

	return RotateKeyResult{
		KeyID:                      resp.KeyID,
		PublicKeyPEM:               resp.PublicKeyPEM,
		KeyType:                    resp.KeyType,
		KeyVersion:                 resp.KeyVersion,
		CertificateReissueRequired: resp.CertificateReissueRequired,
	}, nil
}

// OTAImagePublicKeyResult is the result of xkms.exportOTAImagePublicKey: the
// board's OTA image public key as the raw 64-byte X||Y and as a COSE_Key.
type OTAImagePublicKeyResult struct {
	KeyID   string `json:"key_id"`
	BoardID string `json:"board_id"`
	Version uint32 `json:"version"`
	Raw     []byte `json:"raw"`
	COSEKey []byte `json:"cose_key"`
	// Algorithm names what the board's key signs with: "ES256".
	Algorithm string `json:"algorithm,omitempty"`
	// PostQuantumRaw and PostQuantumCOSEKey are a pair's HSS/LMS public key.
	PostQuantumRaw     []byte `json:"post_quantum_raw,omitempty"`
	PostQuantumCOSEKey []byte `json:"post_quantum_cose_key,omitempty"`
}

// otaImagePublicKeyResult returns the method's result for resp.
func otaImagePublicKeyResult(resp *transport.OTAImagePublicKeyResponse) OTAImagePublicKeyResult {
	return OTAImagePublicKeyResult{
		KeyID:              resp.KeyID,
		BoardID:            resp.BoardID,
		Version:            resp.Version,
		Raw:                resp.Raw,
		COSEKey:            resp.COSEKey,
		Algorithm:          resp.Algorithm,
		PostQuantumRaw:     resp.PostQuantumRaw,
		PostQuantumCOSEKey: resp.PostQuantumCOSEKey,
	}
}

func (s *Server) handleExportOTAImagePublicKey(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	var params OTAImageKeyParams
	if err := decodeParams(req, &params); err != nil {
		return nil, err
	}

	resp, err := s.xkmsService.ExportOTAImagePublicKey(ctx, params.serviceRequest())
	if err != nil {
		return nil, mapKeyOpError(err)
	}

	return otaImagePublicKeyResult(resp), nil
}

// handleSignOTAImage signs an OTA image with the current version of its
// board's key, which the result's key_version names.
func (s *Server) handleSignOTAImage(ctx context.Context, req *JSONRPCRequest) (interface{}, error) {
	var params OTAImageSignParams
	if err := decodeParams(req, &params); err != nil {
		return nil, err
	}

	resp, err := s.xkmsService.SignOTAImage(ctx, params.serviceRequest())
	if err != nil {
		return nil, mapKeyOpError(err)
	}

	return resp, nil
}
