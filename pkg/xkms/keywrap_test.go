// Copyright (c) 2025 Jeremy Hahn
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

package xkms

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"testing"

	"github.com/jeremyhahn/go-qrdb/pkg/keywrap"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// boundKeyWrapProvider returns a provider bound to a key service holding the
// AES-256-GCM key "aead" in the software backend.
func boundKeyWrapProvider(t *testing.T) (*KeyWrapProvider, *XKMSService) {
	t.Helper()
	svc := cryptoUtilityService(t)
	p := NewKeyWrapProvider("software")
	p.Bind(svc)
	return p, svc
}

func newDEK(t *testing.T) []byte {
	t.Helper()
	dek := make([]byte, 32)
	_, err := rand.Read(dek)
	require.NoError(t, err)
	return dek
}

// TestKeyWrapProvider_WrapsUnderTheNamedKey wraps a DEK under the go-xkms key
// its key reference names and unwraps it back; the wrapped bytes do not hold
// the DEK. go-qrdb resolves the provider by its ID.
func TestKeyWrapProvider_WrapsUnderTheNamedKey(t *testing.T) {
	p, _ := boundKeyWrapProvider(t)
	ctx := context.Background()
	dek := newDEK(t)

	wrapped, err := p.Wrap(ctx, "aead", dek)
	require.NoError(t, err)
	assert.False(t, bytes.Contains(wrapped, dek), "wrapped bytes carry the DEK")

	got, err := p.Unwrap(ctx, "aead", wrapped)
	require.NoError(t, err)
	assert.Equal(t, dek, got)

	reg := keywrap.NewRegistry()
	require.NoError(t, reg.Register(p.ProviderID(), func() (keywrap.Provider, error) { return p, nil }))
	resolved, err := keywrap.Lookup(reg, KeyWrapProviderID)
	require.NoError(t, err)
	assert.Equal(t, KeyWrapProviderID, resolved.ProviderID())
}

// TestKeyWrapProvider_UnwrapFailsClosed answers one detail-free error for a
// tampered envelope, garbage, a different key reference and a missing key.
func TestKeyWrapProvider_UnwrapFailsClosed(t *testing.T) {
	p, svc := boundKeyWrapProvider(t)
	genKey(t, svc, "", "other", "aes-256-gcm", 0)
	ctx := context.Background()

	wrapped, err := p.Wrap(ctx, "aead", newDEK(t))
	require.NoError(t, err)
	var env keyWrapEnvelope
	require.NoError(t, json.Unmarshal(wrapped, &env))
	env.Ciphertext[0] ^= 0xff
	tampered, err := json.Marshal(env)
	require.NoError(t, err)

	cases := map[string]struct {
		keyRef  string
		wrapped []byte
	}{
		"tampered":      {"aead", tampered},
		"garbage":       {"aead", []byte("not an envelope")},
		"other key":     {"other", wrapped},
		"missing key":   {"ghost", wrapped},
		"empty key ref": {"", wrapped},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := p.Unwrap(ctx, tc.keyRef, tc.wrapped)
			var failed *keywrap.UnwrapFailedError
			assert.ErrorAs(t, err, &failed)
		})
	}
}

// TestKeyWrapProvider_TenantScope wraps under a tenant's own key only: the
// key service's tenant scope applies to the context go-qrdb passes.
func TestKeyWrapProvider_TenantScope(t *testing.T) {
	p, svc := boundKeyWrapProvider(t)
	genKey(t, svc, "acme", "acme", "aes-256-gcm", 0)
	dek := newDEK(t)

	wrapped, err := p.Wrap(ctxFor("acme"), "acme", dek)
	require.NoError(t, err)
	got, err := p.Unwrap(ctxFor("acme"), "acme", wrapped)
	require.NoError(t, err)
	assert.Equal(t, dek, got)

	_, err = p.Unwrap(ctxFor("globex"), "acme", wrapped)
	var unwrapFailed *keywrap.UnwrapFailedError
	assert.ErrorAs(t, err, &unwrapFailed, "another tenant unwraps acme's DEK")

	_, err = p.Wrap(ctxFor("globex"), "acme", dek)
	var wrapFailed *keywrap.WrapFailedError
	assert.ErrorAs(t, err, &wrapFailed, "another tenant wraps under acme's key")
}

// TestKeyWrapProvider_Unbound refuses both directions until Bind, and an
// empty key reference on Wrap.
func TestKeyWrapProvider_Unbound(t *testing.T) {
	p := NewKeyWrapProvider("software")
	ctx := context.Background()

	_, err := p.Wrap(ctx, "aead", newDEK(t))
	assert.ErrorIs(t, err, ErrKeyWrapUnbound)
	var wrapFailed *keywrap.WrapFailedError
	assert.ErrorAs(t, err, &wrapFailed)

	_, err = p.Unwrap(ctx, "aead", []byte("{}"))
	assert.ErrorIs(t, err, ErrKeyWrapUnbound)

	bound, _ := boundKeyWrapProvider(t)
	_, err = bound.Wrap(ctx, "", newDEK(t))
	assert.ErrorIs(t, err, ErrInvalidKeyAttributes)
}
