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

// The repository signing-key API (go-xkms#1697) over the MCP JSON-RPC
// methods attestation.signing_key.*.

// SetSigningKeyBinding names the key that signs a repository.
func (t *Transport) SetSigningKeyBinding(ctx context.Context, req *transport.SetSigningKeyBindingRequest) (*transport.SigningKeyBinding, error) {
	return t.keystore().SetSigningKeyBinding(ctx, req)
}

// GetSigningKeyBinding returns a repository's binding.
func (t *Transport) GetSigningKeyBinding(ctx context.Context, req *transport.GetSigningKeyBindingRequest) (*transport.SigningKeyBinding, error) {
	return t.keystore().GetSigningKeyBinding(ctx, req)
}

// ListSigningKeyBindings returns the caller's tenant's bindings.
func (t *Transport) ListSigningKeyBindings(ctx context.Context) (*transport.ListSigningKeyBindingsResponse, error) {
	return t.keystore().ListSigningKeyBindings(ctx)
}

// DeleteSigningKeyBinding removes a repository's binding.
func (t *Transport) DeleteSigningKeyBinding(ctx context.Context, req *transport.DeleteSigningKeyBindingRequest) error {
	return t.keystore().DeleteSigningKeyBinding(ctx, req)
}

// ResolveSigningKey returns the key that signs a repository.
func (t *Transport) ResolveSigningKey(ctx context.Context, req *transport.ResolveSigningKeyRequest) (*transport.SigningKeyResolution, error) {
	return t.keystore().ResolveSigningKey(ctx, req)
}

// SignReleaseCoRIM implements transport.ReleaseSigningService.
func (t *Transport) SignReleaseCoRIM(ctx context.Context, req *transport.SignReleaseCoRIMRequest) (*transport.SignReleaseCoRIMResponse, error) {
	return t.keystore().SignReleaseCoRIM(ctx, req)
}
