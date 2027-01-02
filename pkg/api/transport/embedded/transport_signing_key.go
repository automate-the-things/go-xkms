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

package embedded

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// The repository signing-key API (go-xkms#1697) calls the in-process
// service, which binds each call to the caller's tenant.

// SetSigningKeyBinding names the key that signs a repository.
func (t *Transport) SetSigningKeyBinding(ctx context.Context, req *transport.SetSigningKeyBindingRequest) (*transport.SigningKeyBinding, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SetSigningKeyBinding(t.callContext(ctx), req)
}

// GetSigningKeyBinding returns a repository's binding.
func (t *Transport) GetSigningKeyBinding(ctx context.Context, req *transport.GetSigningKeyBindingRequest) (*transport.SigningKeyBinding, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.GetSigningKeyBinding(t.callContext(ctx), req)
}

// ListSigningKeyBindings returns the caller's tenant's bindings.
func (t *Transport) ListSigningKeyBindings(ctx context.Context) (*transport.ListSigningKeyBindingsResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ListSigningKeyBindings(t.callContext(ctx))
}

// DeleteSigningKeyBinding removes a repository's binding.
func (t *Transport) DeleteSigningKeyBinding(ctx context.Context, req *transport.DeleteSigningKeyBindingRequest) error {
	if !t.connected {
		return ErrNotConnected
	}
	return t.service.DeleteSigningKeyBinding(t.callContext(ctx), req)
}

// ResolveSigningKey returns the key that signs a repository.
func (t *Transport) ResolveSigningKey(ctx context.Context, req *transport.ResolveSigningKeyRequest) (*transport.SigningKeyResolution, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.ResolveSigningKey(t.callContext(ctx), req)
}

// SignReleaseCoRIM implements transport.ReleaseSigningService.
func (t *Transport) SignReleaseCoRIM(ctx context.Context, req *transport.SignReleaseCoRIMRequest) (*transport.SignReleaseCoRIMResponse, error) {
	if !t.connected {
		return nil, ErrNotConnected
	}
	return t.service.SignReleaseCoRIM(t.callContext(ctx), req)
}
