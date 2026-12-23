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

package transport

// OfflineSigningRequest is the signing request of one child of an offline
// root (SPEC row ca-continuity): the offline root signs it away from the
// node, and ImportIssuedCA brings the certificate back.
type OfflineSigningRequest struct {
	// CommonName names the CA identity the request is for.
	CommonName string `json:"common_name"`
	// CSRPEM is the PEM-encoded PKCS#10 request, signed by the identity's
	// key.
	CSRPEM []byte `json:"csr_pem"`
}

// OfflineSigningRequestsRequest asks for the signing requests of the
// children of an offline root still waiting for their certificate.
type OfflineSigningRequestsRequest struct{}

// OfflineSigningRequestsResponse lists one request per waiting child (empty
// when none waits) and the identities still waiting.
type OfflineSigningRequestsResponse struct {
	Requests []OfflineSigningRequest `json:"requests"`
	Awaiting []string                `json:"awaiting"`
}

// ImportIssuedCARequest carries one CA certificate the offline root signed,
// PEM or DER.
type ImportIssuedCARequest struct {
	CertificatePEM []byte `json:"certificate_pem"`
}

// ImportIssuedCAResponse names the identity the certificate completed and
// the identities still waiting; an empty Awaiting means the CA works.
type ImportIssuedCAResponse struct {
	CommonName string   `json:"common_name"`
	Awaiting   []string `json:"awaiting"`
}
