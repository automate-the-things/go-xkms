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

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// keyManagementCall sends one key management RPC and decodes its result.
// GetPublicKey returns the DER public key of a key version.
func (t *Transport) GetPublicKey(ctx context.Context, req *transport.GetPublicKeyRequest) (*transport.GetPublicKeyResponse, error) {
	return t.keystore().GetPublicKey(ctx, req)
}

// RevokeKey takes a key out of service for good.
func (t *Transport) RevokeKey(ctx context.Context, req *transport.RevokeKeyRequest) (*transport.RevokeKeyResponse, error) {
	return t.keystore().RevokeKey(ctx, req)
}

// UpdateKeyStatus enables or disables a key or one of its versions.
func (t *Transport) UpdateKeyStatus(ctx context.Context, req *transport.UpdateKeyStatusRequest) (*transport.UpdateKeyStatusResponse, error) {
	return t.keystore().UpdateKeyStatus(ctx, req)
}

// ScheduleKeyDeletion puts a key into pending deletion for a window.
func (t *Transport) ScheduleKeyDeletion(ctx context.Context, req *transport.ScheduleKeyDeletionRequest) (*transport.KeyDeletionResponse, error) {
	return t.keystore().ScheduleKeyDeletion(ctx, req)
}

// CancelKeyDeletion takes a key out of pending deletion.
func (t *Transport) CancelKeyDeletion(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyDeletionResponse, error) {
	return t.keystore().CancelKeyDeletion(ctx, req)
}

// GetKeyMetadata returns a key's metadata.
func (t *Transport) GetKeyMetadata(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyMetadataResponse, error) {
	return t.keystore().GetKeyMetadata(ctx, req)
}

// UpdateKeyMetadata updates a key's name, description and tags.
func (t *Transport) UpdateKeyMetadata(ctx context.Context, req *transport.UpdateKeyMetadataRequest) (*transport.KeyMetadataResponse, error) {
	return t.keystore().UpdateKeyMetadata(ctx, req)
}

// SetKeyPolicy sets or replaces a key's access policy.
func (t *Transport) SetKeyPolicy(ctx context.Context, req *transport.SetKeyPolicyRequest) (*transport.SetKeyPolicyResponse, error) {
	return t.keystore().SetKeyPolicy(ctx, req)
}

// GetKeyPolicy returns a key's access policy.
func (t *Transport) GetKeyPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.GetKeyPolicyResponse, error) {
	return t.keystore().GetKeyPolicy(ctx, req)
}

// DeleteKeyPolicy removes a key's access policy.
func (t *Transport) DeleteKeyPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyManagementResponse, error) {
	return t.keystore().DeleteKeyPolicy(ctx, req)
}

// SetKeyRotationPolicy sets or replaces a key's rotation policy.
func (t *Transport) SetKeyRotationPolicy(ctx context.Context, req *transport.SetKeyRotationPolicyRequest) (*transport.KeyRotationPolicyResponse, error) {
	return t.keystore().SetKeyRotationPolicy(ctx, req)
}

// GetKeyRotationPolicy returns a key's rotation policy.
func (t *Transport) GetKeyRotationPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyRotationPolicyResponse, error) {
	return t.keystore().GetKeyRotationPolicy(ctx, req)
}

// DeleteKeyRotationPolicy removes a key's rotation policy.
func (t *Transport) DeleteKeyRotationPolicy(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyManagementResponse, error) {
	return t.keystore().DeleteKeyRotationPolicy(ctx, req)
}

// GetSupportedAlgorithms returns the key algorithms a backend supports.
func (t *Transport) GetSupportedAlgorithms(ctx context.Context, req *transport.BackendRequest) (*transport.GetSupportedAlgorithmsResponse, error) {
	return t.keystore().GetSupportedAlgorithms(ctx, req)
}

// BackendStatus reports a backend's type, capabilities and health.
func (t *Transport) BackendStatus(ctx context.Context, req *transport.BackendRequest) (*transport.BackendStatusResponse, error) {
	return t.keystore().BackendStatus(ctx, req)
}

// BackendTest runs a non-destructive seal round trip on a backend.
func (t *Transport) BackendTest(ctx context.Context, req *transport.BackendRequest) (*transport.BackendTestResponse, error) {
	return t.keystore().BackendTest(ctx, req)
}

// SetKeySafety sets a symmetric AEAD key's usage limits.
func (t *Transport) SetKeySafety(ctx context.Context, req *transport.SetKeySafetyRequest) (*transport.KeyManagementResponse, error) {
	return t.keystore().SetKeySafety(ctx, req)
}

// ClearKeySafety removes a key's usage limits.
func (t *Transport) ClearKeySafety(ctx context.Context, req *transport.KeyManagementRequest) (*transport.KeyManagementResponse, error) {
	return t.keystore().ClearKeySafety(ctx, req)
}

// SafetyCheck returns the keys at or past their usage warning threshold.
func (t *Transport) SafetyCheck(ctx context.Context, req *transport.SafetyCheckRequest) (*transport.SafetyCheckResponse, error) {
	return t.keystore().SafetyCheck(ctx, req)
}

// SafetyReport returns the usage of every key with usage limits.
func (t *Transport) SafetyReport(ctx context.Context, req *transport.SafetyReportRequest) (*transport.SafetyReportResponse, error) {
	return t.keystore().SafetyReport(ctx, req)
}
