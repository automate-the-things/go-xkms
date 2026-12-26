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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// A caller that changes the public key a handle shows does not change the
// CA key: a software key's Public points into the private key.
func TestHandle_PublicKeyIsACopy(t *testing.T) {
	ctx := context.Background()
	svc := NewForBackend(newSoftwareBase(t))
	created, err := svc.CreateCAKey(ctx, "t-pub", kms.TenantRootCAID, x509.ECDSA)
	require.NoError(t, err)
	found, err := svc.CASigner(ctx, "t-pub", kms.TenantRootCAID)
	require.NoError(t, err)

	inner, err := svc.backendSigner(ctx, "t-pub", kms.TenantRootCAID)
	require.NoError(t, err)
	want := inner.Public().(*ecdsa.PublicKey)
	for _, handle := range []crypto.Signer{created, found} {
		assert.True(t, want.Equal(handle.Public()))
		assert.NotSame(t, want, handle.Public())
	}

	// backendSigner may answer a fresh key on each call; a handle made from
	// one signer must be apart from that signer.
	handle, err := svc.newHandle("t-pub", kms.TenantRootCAID, inner.Public())
	require.NoError(t, err)
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	*handle.Public().(*ecdsa.PublicKey) = other.PublicKey
	assert.False(t, want.Equal(&other.PublicKey), "a handle's public key must not alias the backend's key")
}

// stalledListBackend never answers a listing once stalled, until the
// caller's context ends.
type stalledListBackend struct {
	xkms.Backend
	stalled bool
}

func (b *stalledListBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if b.stalled {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return b.Backend.ListKeys(ctx)
}

// A backend that never answers the key lookup cannot hold a signature for
// good.
func TestHandle_SignLookupIsBounded(t *testing.T) {
	base := &stalledListBackend{Backend: newSoftwareBase(t)}
	svc := NewForBackend(base)
	signer, err := svc.CreateCAKey(context.Background(), "t-stall", kms.TenantRootCAID, x509.ECDSA)
	require.NoError(t, err)
	svc.lookupTimeout = 20 * time.Millisecond
	base.stalled = true

	done := make(chan error, 1)
	go func() {
		_, err := signer.Sign(rand.Reader, make([]byte, 32), crypto.SHA256)
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("Sign waited on a backend that never answers the lookup")
	}
}

// A destroyed key's resource keeps its curve or modulus size, so a create
// that asks for another is refused, whether or not the listing says so.
func TestCreateCAKey_DestroyedKeyOfAnotherSizeIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name, first, second string
		noSize              bool
	}{
		{"curve", "P-256", "P-384", false},
		{"modulus", "RSA-2048", "RSA-3072", false},
		{"curve the listing leaves out", "P-256", "P-384", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			soft, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
			require.NoError(t, err)
			provider := &destroyingKeyProvider{KeyProvider: soft}
			base, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
			require.NoError(t, err)
			t.Cleanup(func() { _ = base.Close() })
			svc := NewForBackend(base)

			_, err = svc.CreateSigningKey(ctx, "t-size", kms.KeyPurposeTenantRootCA, tc.first)
			require.NoError(t, err)
			require.NoError(t, svc.DeleteCA(ctx, "t-size", kms.TenantRootCAID))

			provider.listNoSize = tc.noSize
			rotations := provider.rotations
			_, err = svc.CreateSigningKey(ctx, "t-size", kms.KeyPurposeTenantRootCA, tc.second)
			require.ErrorIs(t, err, kms.ErrInvalidInput)
			if !tc.noSize {
				require.Equal(t, rotations, provider.rotations, "a size the listing names is refused before a key is made")
			}
			_, err = svc.CASigner(ctx, "t-size", kms.TenantRootCAID)
			require.Error(t, err, "no key of the wrong size is left live")

			provider.listNoSize = false
			_, err = svc.CreateSigningKey(ctx, "t-size", kms.KeyPurposeTenantRootCA, tc.first)
			require.NoError(t, err, "the resource's own size is still renewed")
		})
	}
}
