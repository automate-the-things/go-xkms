// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

package backendkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/keyslot"
	"github.com/jeremyhahn/go-xkms/internal/tenantca"
	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// No two tenant and CA ID pairs share a key name, and one tenant's name
// prefix never matches the names of a tenant whose ID begins with it.
func TestKeyName_TenantsNeverShareANameOrPrefix(t *testing.T) {
	assert.NotEqual(t, KeyName("a-b", "c"), KeyName("a", "b-c"))
	assert.NotEqual(t, KeyName("acme", "x-root"), KeyName("acme-x", "root"))
	assert.False(t, strings.HasPrefix(KeyName("acme-x", kms.TenantRootCAID), KeyName("acme", "")),
		"tenant acme's prefix matches tenant acme-x's key")
	assert.False(t, strings.HasPrefix(KeyName("acme", kms.TenantRootCAID), KeyName("acme-x", "")))
	assert.True(t, tenantca.IsKeyName(KeyName("acme", kms.TenantRootCAID)), "a tenant CA key name must stay reserved")
}

// ListSigningKeys lists the tenant's own CAs by CA ID, not those of a tenant
// whose ID begins with it.
func TestListSigningKeys_OwnTenantOnly(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc := NewForBackend(base)

	_, err = svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, x509.ECDSA)
	require.NoError(t, err)
	_, err = svc.CreateCAKey(ctx, "acme-x", kms.TenantRootCAID, x509.ECDSA)
	require.NoError(t, err)
	_, err = svc.CreateCAKey(ctx, "acme-x", "issuing-1", x509.ECDSA)
	require.NoError(t, err)

	keys, err := svc.ListSigningKeys(ctx, "acme")
	require.NoError(t, err)
	require.Len(t, keys, 1)
	assert.Equal(t, kms.TenantRootCAID, keys[0].KeyID)
	assert.Equal(t, kms.KeyPurposeTenantRootCA, keys[0].Purpose)

	keys, err = svc.ListSigningKeys(ctx, "acme-x")
	require.NoError(t, err)
	ids := make([]string, 0, len(keys))
	for _, k := range keys {
		ids = append(ids, k.KeyID)
	}
	assert.ElementsMatch(t, []string{kms.TenantRootCAID, "issuing-1"}, ids)
}

// A backend with a fixed key slot puts every generated key in one slot, so a
// second CA key would overwrite the first: the service refuses to provision
// on it, and the first key stays the only key the slot ever received.
func TestCreateCAKey_RefusesFixedSlotBackend(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	unregister := keyslot.Register(func(p any) (bool, bool) {
		if p == base.KeyProvider() {
			return true, true
		}
		return false, false
	})
	t.Cleanup(unregister)
	svc := NewForBackend(base)

	_, err = svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, x509.ECDSA)
	require.ErrorIs(t, err, ErrFixedSlot)
	_, err = svc.CreateCAKey(ctx, "acme", "int-issuing-1", x509.ECDSA)
	require.ErrorIs(t, err, ErrFixedSlot)
	keys, err := base.ListKeys(ctx)
	require.NoError(t, err)
	assert.Empty(t, keys, "a fixed-slot backend must receive no tenant CA key")
}


// A signing key request names its size or curve: the key made has that size
// or curve, and a request the service cannot honour is refused, never served
// with a weaker key.
func TestCreateSigningKey_HonoursOrRefusesTheRequestedAlgorithm(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc := NewForBackend(base)

	_, err = svc.CreateSigningKey(ctx, "rsa", kms.KeyPurposeTenantRootCA, "RSA-4096")
	require.NoError(t, err)
	signer, err := svc.CASigner(ctx, "rsa", kms.TenantRootCAID)
	require.NoError(t, err)
	rsaPub, ok := signer.Public().(*rsa.PublicKey)
	require.True(t, ok, "RSA-4096 must make an RSA key")
	assert.Equal(t, 4096, rsaPub.N.BitLen())

	_, err = svc.CreateSigningKey(ctx, "ec", kms.KeyPurposeTenantRootCA, "ECDSA-P384")
	require.NoError(t, err)
	signer, err = svc.CASigner(ctx, "ec", kms.TenantRootCAID)
	require.NoError(t, err)
	ecPub, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok, "ECDSA-P384 must make an ECDSA key")
	assert.Equal(t, elliptic.P384(), ecPub.Curve)

	for _, weak := range []string{"RSA-1024", "ECDSA-P192", "RSA-4097", "ECX"} {
		_, err = svc.CreateSigningKey(ctx, "weak", kms.KeyPurposeTenantRootCA, weak)
		require.ErrorIs(t, err, kms.ErrInvalidInput, weak)
	}
	keys, err := svc.ListSigningKeys(ctx, "weak")
	require.NoError(t, err)
	assert.Empty(t, keys, "a refused algorithm must make no key")
}


// gatedBackend makes concurrent CreateCAKey calls meet inside the existing-key
// lookup: each ListKeys waits a moment for a second caller before it lists.
type gatedBackend struct {
	xkms.Backend
	callers   atomic.Int32
	met       chan struct{}
	generated atomic.Int32
}

// GenerateECDSA counts the generates that reach the backend: a backend may
// replace a key of the same name rather than refuse it.
func (g *gatedBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	g.generated.Add(1)
	return g.Backend.GenerateECDSA(ctx, attrs)
}

func newGatedBackend(b xkms.Backend) *gatedBackend {
	return &gatedBackend{Backend: b, met: make(chan struct{})}
}

func (g *gatedBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if g.callers.Add(1) == 2 {
		close(g.met)
	}
	select {
	case <-g.met:
	case <-time.After(200 * time.Millisecond):
	}
	return g.Backend.ListKeys(ctx)
}

// Concurrent creations of one tenant CA key make one key: the second is
// refused, never generated beside the first.
func TestCreateCAKey_ConcurrentCreationsMakeOneKey(t *testing.T) {
	ctx := context.Background()
	provider, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	gated := newGatedBackend(base)
	svc := NewForBackend(gated)

	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := svc.CreateCAKey(ctx, "acme", kms.TenantRootCAID, x509.ECDSA); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int32(1), ok.Load(), "exactly one concurrent creation must succeed")
	assert.Equal(t, int32(1), gated.generated.Load(), "the backend must receive one generate for one CA key")
}
