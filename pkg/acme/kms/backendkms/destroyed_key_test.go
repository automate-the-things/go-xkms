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

package backendkms

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// destroyingKeyProvider behaves like Cloud KMS: DeleteKey destroys the key's
// versions but the key resource stays listed, its name cannot be generated
// again, and its signer reports backenderr.ErrKeyDestroyed; the provider's
// RotateKey gives the resource a fresh version.
type destroyingKeyProvider struct {
	types.KeyProvider
	mu        sync.Mutex
	destroyed map[string]bool
	rotations int
	// listNoSize lists the keys without their curve or modulus size.
	listNoSize bool
}

func (p *destroyingKeyProvider) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	keys, err := p.KeyProvider.ListKeys(ctx)
	if err != nil || !p.listNoSize {
		return keys, err
	}
	out := make([]*types.KeyAttributes, 0, len(keys))
	for _, k := range keys {
		c := *k
		c.ECCAttributes, c.RSAAttributes = nil, nil
		out = append(out, &c)
	}
	return out, nil
}

func (p *destroyingKeyProvider) isDestroyed(cn string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.destroyed[cn]
}

func (p *destroyingKeyProvider) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.destroyed[attrs.CN] {
		return backenderr.ErrKeyDestroyed
	}
	if p.destroyed == nil {
		p.destroyed = map[string]bool{}
	}
	p.destroyed[attrs.CN] = true
	return nil
}

func (p *destroyingKeyProvider) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if p.isDestroyed(attrs.CN) {
		return nil, backend.ErrKeyAlreadyExists
	}
	return p.KeyProvider.GenerateKey(ctx, attrs)
}

// sized gives a listed key without its curve the curve the resource has,
// which a cloud KMS knows and the software provider asks for.
func (p *destroyingKeyProvider) sized(attrs *types.KeyAttributes) *types.KeyAttributes {
	if !p.listNoSize || attrs.KeyAlgorithm != x509.ECDSA || attrs.ECCAttributes != nil {
		return attrs
	}
	c := *attrs
	c.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()}
	return &c
}

func (p *destroyingKeyProvider) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	attrs = p.sized(attrs)
	if err := p.KeyProvider.RotateKey(ctx, attrs); err != nil {
		return err
	}
	p.mu.Lock()
	delete(p.destroyed, attrs.CN)
	p.rotations++
	p.mu.Unlock()
	return nil
}

func (p *destroyingKeyProvider) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if p.isDestroyed(attrs.CN) {
		return nil, backenderr.ErrKeyDestroyed
	}
	return p.KeyProvider.GetKey(ctx, p.sized(attrs))
}

func (p *destroyingKeyProvider) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if p.isDestroyed(attrs.CN) {
		return nil, backenderr.ErrKeyDestroyed
	}
	return p.KeyProvider.Signer(ctx, p.sized(attrs))
}

// TestCreateCAKey_DestroyedRetainedKeyIsRenewed: on a backend that keeps a
// deleted key's resource listed (GCP KMS), a deleted tenant root CA can be
// created again under the same tenant ID, and the new key signs. A live key
// is still refused.
func TestCreateCAKey_DestroyedRetainedKeyIsRenewed(t *testing.T) {
	ctx := context.Background()
	soft, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	provider := &destroyingKeyProvider{KeyProvider: soft}
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })
	svc := NewForBackend(base)

	first, err := svc.CreateCAKey(ctx, "gcp-tenant", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err)
	_, err = svc.CreateCAKey(ctx, "gcp-tenant", kms.TenantRootCAID, "ECDSA", nil)
	require.Error(t, err, "a live key is never replaced")
	assert.Zero(t, provider.rotations)

	require.NoError(t, svc.DeleteCA(ctx, "gcp-tenant", kms.TenantRootCAID))
	keys, err := base.ListKeys(ctx)
	require.NoError(t, err)
	require.NotEmpty(t, keys, "the fake keeps the deleted key's resource listed")
	require.NoError(t, svc.DeleteCA(ctx, "gcp-tenant", kms.TenantRootCAID), "deleting a destroyed key again is a no-op")

	_, err = svc.CreateCAKey(ctx, "gcp-tenant", kms.TenantRootCAID, "RSA", nil)
	require.ErrorIs(t, err, kms.ErrInvalidInput, "the retained resource keeps its algorithm")

	second, err := svc.CreateCAKey(ctx, "gcp-tenant", kms.TenantRootCAID, "ECDSA", nil)
	require.NoError(t, err, "a deleted CA is created again under the same tenant ID")
	assert.Equal(t, 1, provider.rotations)
	digest := make([]byte, 32)
	_, err = second.Sign(rand.Reader, digest, crypto.SHA256)
	require.NoError(t, err)
	assert.NotEqual(t, first.Public(), second.Public(), "the new version is a new key")
}
