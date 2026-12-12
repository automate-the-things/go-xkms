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

package grpc

import (
	"context"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// The repository signing-key API is served by pbconv.SigningKeyClient,
// shared by the gRPC and Unix-socket transports, once this transport holds
// a connection.

// signingKeys returns the shared signing-key client over this transport's
// connection, or ErrNotConnected before it holds one.
func (t *Transport) signingKeys() (pbconv.SigningKeyClient, error) {
	client := t.snapshot().client
	if client == nil {
		return pbconv.SigningKeyClient{}, ErrNotConnected
	}
	return pbconv.SigningKeyClient{Client: client}, nil
}

// SetSigningKeyBinding names the key that signs a repository.
func (t *Transport) SetSigningKeyBinding(ctx context.Context, req *transport.SetSigningKeyBindingRequest) (*transport.SigningKeyBinding, error) {
	c, err := t.signingKeys()
	if err != nil {
		return nil, err
	}
	return c.SetSigningKeyBinding(ctx, req)
}

// GetSigningKeyBinding returns a repository's binding.
func (t *Transport) GetSigningKeyBinding(ctx context.Context, req *transport.GetSigningKeyBindingRequest) (*transport.SigningKeyBinding, error) {
	c, err := t.signingKeys()
	if err != nil {
		return nil, err
	}
	return c.GetSigningKeyBinding(ctx, req)
}

// ListSigningKeyBindings returns the caller's tenant's bindings.
func (t *Transport) ListSigningKeyBindings(ctx context.Context) (*transport.ListSigningKeyBindingsResponse, error) {
	c, err := t.signingKeys()
	if err != nil {
		return nil, err
	}
	return c.ListSigningKeyBindings(ctx)
}

// DeleteSigningKeyBinding removes a repository's binding.
func (t *Transport) DeleteSigningKeyBinding(ctx context.Context, req *transport.DeleteSigningKeyBindingRequest) error {
	c, err := t.signingKeys()
	if err != nil {
		return err
	}
	return c.DeleteSigningKeyBinding(ctx, req)
}

// ResolveSigningKey returns the key that signs a repository.
func (t *Transport) ResolveSigningKey(ctx context.Context, req *transport.ResolveSigningKeyRequest) (*transport.SigningKeyResolution, error) {
	c, err := t.signingKeys()
	if err != nil {
		return nil, err
	}
	return c.ResolveSigningKey(ctx, req)
}

// SignCoRIM signs a repository's CoRIM with the key that signs the
// repository.
func (t *Transport) SignCoRIM(ctx context.Context, req *transport.SignCoRIMRequest) (*transport.SignedCoRIM, error) {
	c, err := t.signingKeys()
	if err != nil {
		return nil, err
	}
	return c.SignCoRIM(ctx, req)
}

// SignImage signs an image with the key that signs its repository.
func (t *Transport) SignImage(ctx context.Context, req *transport.SignImageRequest) (*transport.SignedImage, error) {
	// The configuration is the caller's pointer, so the constructor's check
	// is repeated before a registry credential is sent (ruling 152).
	// The guard and the RPC use one snapshot of the published client and
	// its security state, so a concurrent reconnect cannot split them.
	client := t.snapshot().client
	if req != nil && req.Registry != nil {
		var err error
		if client, err = t.secureClient(); err != nil {
			return nil, err
		}
	}
	if client == nil {
		return nil, ErrNotConnected
	}
	return pbconv.SigningKeyClient{Client: client}.SignImage(ctx, req)
}

// SignReleaseCoRIM implements transport.ReleaseSigningService.
func (t *Transport) SignReleaseCoRIM(ctx context.Context, req *transport.SignReleaseCoRIMRequest) (*transport.SignReleaseCoRIMResponse, error) {
	c, err := t.signingKeys()
	if err != nil {
		return nil, err
	}
	return c.SignReleaseCoRIM(ctx, req)
}
