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

package wire

import "github.com/jeremyhahn/go-xkms/pkg/api/transport"

// SaveCertChainRequest is the body of POST /api/v1/certs/{id}/chain.
type SaveCertChainRequest struct {
	Backend      string   `json:"backend,omitempty"` // Not read by the server: the required backend query parameter names the backend
	CertChainPEM []string `json:"cert_chain_pem"`
}

// NewSaveCertChainRequest builds the wire body of req. The key ID travels in
// the route.
func NewSaveCertChainRequest(req *transport.SaveCertificateChainRequest) SaveCertChainRequest {
	return SaveCertChainRequest{Backend: req.Backend, CertChainPEM: req.ChainPEM}
}

// GetCertChainResponse is the response of GET /api/v1/certs/{id}/chain.
type GetCertChainResponse struct {
	KeyID        string   `json:"key_id"`
	CertChainPEM []string `json:"cert_chain_pem"`
}

// Transport returns r as the transport contract's response.
func (r GetCertChainResponse) Transport() *transport.GetCertificateChainResponse {
	return &transport.GetCertificateChainResponse{KeyID: r.KeyID, ChainPEM: r.CertChainPEM}
}
