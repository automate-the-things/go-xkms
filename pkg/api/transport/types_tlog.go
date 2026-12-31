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

import "context"

// TransparencyLogService appends to and proves a tenant's transparency logs.
// Every call acts on the caller's own tenant; TenantID may name it or stay
// empty, and naming another tenant is refused as not found.
type TransparencyLogService interface {
	// TransparencyLogAppend appends an entry under the caller's SPIFFE ID and
	// answers its log and index. Permission: the kind's own append or revoke
	// action on transparency_log.
	TransparencyLogAppend(ctx context.Context, req *TransparencyLogAppendRequest) (*TransparencyLogAppendResponse, error)

	// TransparencyLogHead returns a log's current head and its signed
	// checkpoint. Permission: transparency_log:get.
	TransparencyLogHead(ctx context.Context, req *TransparencyLogHeadRequest) (*TransparencyLogHeadResponse, error)

	// TransparencyLogInclusionProof returns the RFC 9162 proof that an entry
	// is in a tree of the log. Permission: transparency_log:get.
	TransparencyLogInclusionProof(ctx context.Context, req *TransparencyLogInclusionProofRequest) (*TransparencyLogInclusionProofResponse, error)

	// TransparencyLogConsistencyProof returns the RFC 9162 proof that one
	// tree of the log is a prefix of another. Permission:
	// transparency_log:get.
	TransparencyLogConsistencyProof(ctx context.Context, req *TransparencyLogConsistencyProofRequest) (*TransparencyLogConsistencyProofResponse, error)
}

// TransparencyLogServicer is the server side of TransparencyLogService.
type TransparencyLogServicer interface {
	TransparencyLogService
}

// TransparencyLogAppendRequest names the entry to append. The entry's SPIFFE
// ID is the caller's and is no field of the request.
type TransparencyLogAppendRequest struct {
	TenantID string `json:"tenant_id,omitempty"`
	// Log may name the log Kind belongs to; empty selects it.
	Log string `json:"log,omitempty"`
	// Kind is the entry kind: external, manifest-head, manifest-head-revoked,
	// manifest-declaration, manifest-declaration-revoked or
	// validation-registry-revision.
	Kind string `json:"kind"`
	// Event names what an external entry records; no other kind has it.
	Event string `json:"event,omitempty"`
	// SHA256 is the lower-case hex SHA-256 of the document.
	SHA256 string `json:"sha256"`
	// Reason is why a revocation kind revokes; no other kind has it.
	Reason string `json:"reason,omitempty"`
}

// TransparencyLogAppendResponse locates the appended entry.
type TransparencyLogAppendResponse struct {
	Log   string `json:"log"`
	Index uint64 `json:"index"`
}

// TransparencyLogHeadRequest names the log to read.
type TransparencyLogHeadRequest struct {
	TenantID string `json:"tenant_id,omitempty"`
	Log      string `json:"log"`
}

// TransparencyLogHeadResponse is the log's current tree and the C2SP signed
// note over it.
type TransparencyLogHeadResponse struct {
	Log        string `json:"log"`
	Size       uint64 `json:"size"`
	Root       []byte `json:"root"`
	Checkpoint []byte `json:"checkpoint"`
}

// TransparencyLogInclusionProofRequest names the entry and the tree size to
// prove it in.
type TransparencyLogInclusionProofRequest struct {
	TenantID string `json:"tenant_id,omitempty"`
	Log      string `json:"log"`
	Index    uint64 `json:"index"`
	Size     uint64 `json:"size"`
}

// TransparencyLogInclusionProofResponse is an RFC 9162 inclusion proof.
type TransparencyLogInclusionProofResponse struct {
	Log    string   `json:"log"`
	Index  uint64   `json:"index"`
	Size   uint64   `json:"size"`
	Hashes [][]byte `json:"hashes"`
}

// TransparencyLogConsistencyProofRequest names the two tree sizes to compare.
type TransparencyLogConsistencyProofRequest struct {
	TenantID string `json:"tenant_id,omitempty"`
	Log      string `json:"log"`
	Size1    uint64 `json:"size1"`
	Size2    uint64 `json:"size2"`
}

// TransparencyLogConsistencyProofResponse is an RFC 9162 consistency proof.
type TransparencyLogConsistencyProofResponse struct {
	Log    string   `json:"log"`
	Size1  uint64   `json:"size1"`
	Size2  uint64   `json:"size2"`
	Hashes [][]byte `json:"hashes"`
}
