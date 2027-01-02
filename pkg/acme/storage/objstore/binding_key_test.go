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

package objstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/dektest"
)

const testBindingKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"

// bindingKeyFixture is a tenant-aware factory over a raw store the test can
// read, encrypting under a keyring the test can make unavailable.
type bindingKeyFixture struct {
	raw     xkmsstorage.Backend
	keyring *dektest.Keyring
	factory *TenantAwareFactory
}

func newBindingKeyFixture(t *testing.T) *bindingKeyFixture {
	t.Helper()
	raw := xkmsstorage.NewMemory()
	kv, err := kvadapter.New(raw)
	require.NoError(t, err)
	keyring := dektest.New(t)
	sealer, err := NewKeyringKeySealer(keyring, dektest.ServiceContext)
	require.NoError(t, err)
	factory, err := NewTenantAwareFactoryFromKVStore(kv, WithBindingKeySealer(sealer))
	require.NoError(t, err)
	return &bindingKeyFixture{raw: raw, keyring: keyring, factory: factory}
}

func (f *bindingKeyFixture) dao(t *testing.T, tenantID string) *bindingDAO {
	t.Helper()
	var factory storage.Factory = f.factory
	if tenantID != "" {
		scoped, err := f.factory.ForTenant(tenantID)
		require.NoError(t, err)
		factory = scoped
	}
	d, err := factory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	return d.(*bindingDAO)
}

func testBinding(tenantID, kid string) *entities.ExternalAccountBinding {
	return &entities.ExternalAccountBinding{
		ID: kid, TenantID: tenantID, MACKey: testBindingKey, MACAlgorithm: "HS256", Status: entities.EABStatusActive,
	}
}

// requireNoClearKey reads every raw value of the store and requires that the
// binding is there and its MAC key is not, in either encoding.
func requireNoClearKey(t *testing.T, raw xkmsstorage.Backend, kid string) {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(testBindingKey)
	require.NoError(t, err)
	keys, err := raw.List(context.Background(), "")
	require.NoError(t, err)
	found := false
	for _, key := range keys {
		value, err := raw.Get(context.Background(), key)
		require.NoError(t, err)
		found = found || bytes.Contains(value, []byte(kid))
		assert.False(t, bytes.Contains(value, []byte(testBindingKey)), "%s holds the MAC key", key)
		assert.False(t, bytes.Contains(value, decoded), "%s holds the decoded MAC key", key)
	}
	require.True(t, found, "the binding's raw record was read")
}

// TestBindingKey_StoredEncrypted: on every write path the raw record holds no
// MAC key, and the key opens again from the record read back.
func TestBindingKey_StoredEncrypted(t *testing.T) {
	ctx := context.Background()
	writes := map[string]func(*bindingDAO, *entities.ExternalAccountBinding) error{
		"Save": func(d *bindingDAO, b *entities.ExternalAccountBinding) error { return d.Save(ctx, b) },
		"SaveIfAbsent": func(d *bindingDAO, b *entities.ExternalAccountBinding) error {
			_, err := d.SaveIfAbsent(ctx, b)
			return err
		},
	}
	f := newBindingKeyFixture(t)
	for name, write := range writes {
		for _, tenantID := range []string{"", "tenant-a", "tenant-b"} {
			t.Run(name+"/"+tenantID, func(t *testing.T) {
				kid := "kid-" + name + "-" + tenantID
				d := f.dao(t, tenantID)
				require.NoError(t, write(d, testBinding(tenantID, kid)))
				requireNoClearKey(t, f.raw, kid)

				stored, err := d.Get(ctx, entities.StringToEntityID(kid))
				require.NoError(t, err)
				assert.Empty(t, stored.MACKey, "a read does not open the key")
				key, err := d.OpenMACKey(ctx, stored)
				require.NoError(t, err)
				assert.Equal(t, testBindingKey, key)

				// A status change is one conditional write on the record.
				next := *stored
				next.MarkUsed(7)
				swapped, err := d.CompareAndSwap(ctx, stored, &next)
				require.NoError(t, err)
				assert.True(t, swapped)
				requireNoClearKey(t, f.raw, kid)
			})
		}
	}
}

// requestRecorder keeps the requests a sealer makes of its keyring.
type requestRecorder struct {
	*dektest.Keyring
	encrypted []*transport.TenantDEKEncryptRequest
	decrypted []*transport.TenantDEKDecryptRequest
}

func (r *requestRecorder) TenantDEKEncrypt(ctx context.Context, req *transport.TenantDEKEncryptRequest) (*transport.TenantDEKEncryptResponse, error) {
	r.encrypted = append(r.encrypted, req)
	return r.Keyring.TenantDEKEncrypt(ctx, req)
}

func (r *requestRecorder) TenantDEKDecrypt(ctx context.Context, req *transport.TenantDEKDecryptRequest) (*transport.TenantDEKDecryptResponse, error) {
	r.decrypted = append(r.decrypted, req)
	return r.Keyring.TenantDEKDecrypt(ctx, req)
}

// TestBindingKey_SystemTenantKeyring: the records of every ACME tenant are in
// the system tenant's store, so its keyring is the one used, and the ACME
// tenant and the key identifier are in the associated data.
func TestBindingKey_SystemTenantKeyring(t *testing.T) {
	keyring := &requestRecorder{Keyring: dektest.New(t)}
	sealer, err := NewKeyringKeySealer(keyring, dektest.ServiceContext)
	require.NoError(t, err)
	seen := map[string]bool{}
	for _, b := range [][2]string{{"", "kid"}, {"tenant-a", "kid"}, {"tenant-b", "kid"}, {"tenant-a", "kid-2"}, {"tenant-a/kid", "2"}} {
		sealed, err := sealer.SealBindingKey(t.Context(), b[0], b[1], testBindingKey)
		require.NoError(t, err)
		_, err = sealer.OpenBindingKey(t.Context(), b[0], b[1], sealed)
		require.NoError(t, err)
		enc, dec := keyring.encrypted[len(keyring.encrypted)-1], keyring.decrypted[len(keyring.decrypted)-1]
		assert.Equal(t, qrdbsdk.SystemTenantID, enc.TenantID)
		assert.Equal(t, qrdbsdk.SystemTenantID, dec.TenantID)
		assert.Empty(t, enc.KeyName)
		assert.Empty(t, dec.KeyName)
		assert.Equal(t, enc.AAD, dec.AAD)
		assert.False(t, seen[string(enc.AAD)], "associated data is one binding's alone")
		seen[string(enc.AAD)] = true
	}
}

// TestBindingKey_KeyringUnavailable: a keyring that cannot be read is an
// error on every write path and on open, and nothing is stored.
func TestBindingKey_KeyringUnavailable(t *testing.T) {
	ctx := context.Background()
	f := newBindingKeyFixture(t)
	d := f.dao(t, "tenant-a")
	binding := testBinding("tenant-a", "kid-a")
	require.NoError(t, d.Save(ctx, binding))
	before, err := f.raw.List(ctx, "")
	require.NoError(t, err)

	unavailable := errors.New("keyring unavailable")
	f.keyring.SetUnavailable(unavailable)
	_, err = d.OpenMACKey(ctx, binding)
	require.ErrorIs(t, err, unavailable)
	refused := testBinding("tenant-a", "kid-c")
	require.ErrorIs(t, d.Save(ctx, refused), unavailable)
	_, err = d.SaveIfAbsent(ctx, refused)
	require.ErrorIs(t, err, unavailable)
	_, err = d.CompareAndSwap(ctx, binding, refused)
	require.ErrorIs(t, err, unavailable)
	assert.Empty(t, refused.SealedMACKey)
	after, err := f.raw.List(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, before, after, "a refused binding stores nothing")

	f.keyring.SetUnavailable(nil)
	key, err := d.OpenMACKey(ctx, binding)
	require.NoError(t, err)
	assert.Equal(t, testBindingKey, key)
}

// TestBindingKey_ServiceContext: the keyring is called on the context the
// node's binder returns, and not called when the binder fails.
func TestBindingKey_ServiceContext(t *testing.T) {
	keyring := &requestRecorder{Keyring: dektest.New(t)}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	sealer, err := NewKeyringKeySealer(keyring, func(context.Context) (context.Context, error) { return canceled, nil })
	require.NoError(t, err)
	_, err = sealer.SealBindingKey(t.Context(), "tenant-a", "kid", testBindingKey)
	require.ErrorIs(t, err, context.Canceled)
	_, err = sealer.OpenBindingKey(t.Context(), "tenant-a", "kid", []byte("sealed"))
	require.ErrorIs(t, err, context.Canceled)
	require.Len(t, keyring.encrypted, 1)
	require.Len(t, keyring.decrypted, 1)

	noPrincipal := errors.New("no service principal")
	sealer, err = NewKeyringKeySealer(keyring, func(context.Context) (context.Context, error) { return nil, noPrincipal })
	require.NoError(t, err)
	_, err = sealer.SealBindingKey(t.Context(), "tenant-a", "kid", testBindingKey)
	require.ErrorIs(t, err, noPrincipal)
	_, err = sealer.OpenBindingKey(t.Context(), "tenant-a", "kid", []byte("sealed"))
	require.ErrorIs(t, err, noPrincipal)
	assert.Len(t, keyring.encrypted, 1)
	assert.Len(t, keyring.decrypted, 1)
}

// TestBindingKey_Refusals: a key is never written in the clear, and never
// opened for a binding or tenant it was not sealed for.
func TestBindingKey_Refusals(t *testing.T) {
	ctx := context.Background()
	f := newBindingKeyFixture(t)
	d := f.dao(t, "tenant-a")
	binding := testBinding("tenant-a", "kid-a")
	require.NoError(t, d.Save(ctx, binding))

	t.Run("another binding", func(t *testing.T) {
		other := *binding
		other.ID = "kid-b"
		_, err := d.OpenMACKey(ctx, &other)
		require.ErrorIs(t, err, dektest.ErrAuthenticationFailed)
	})
	t.Run("another tenant", func(t *testing.T) {
		other := *binding
		other.TenantID = "tenant-b"
		_, err := d.OpenMACKey(ctx, &other)
		require.ErrorIs(t, err, dektest.ErrAuthenticationFailed)
	})
	t.Run("moved to another stored record", func(t *testing.T) {
		for _, target := range []*entities.ExternalAccountBinding{
			testBinding("tenant-a", "kid-moved"), testBinding("tenant-b", "kid-a"),
		} {
			to := f.dao(t, target.TenantID)
			target.MACKey, target.SealedMACKey = "", binding.SealedMACKey
			require.NoError(t, to.Save(ctx, target))
			stored, err := to.Get(ctx, entities.StringToEntityID(target.ID))
			require.NoError(t, err)
			_, err = to.OpenMACKey(ctx, stored)
			require.ErrorIs(t, err, dektest.ErrAuthenticationFailed)
		}
	})
	t.Run("another keyring", func(t *testing.T) {
		_, err := newBindingKeyFixture(t).dao(t, "tenant-a").OpenMACKey(ctx, binding)
		require.ErrorIs(t, err, dektest.ErrAuthenticationFailed)
	})
	t.Run("a record without an encrypted key", func(t *testing.T) {
		_, err := d.OpenMACKey(ctx, &entities.ExternalAccountBinding{ID: "old"})
		require.ErrorIs(t, err, ErrBindingKeyNotSealed)
	})
	t.Run("no sealer", func(t *testing.T) {
		kv, err := kvadapter.New(xkmsstorage.NewMemory())
		require.NoError(t, err)
		factory, err := NewFactoryFromKVStore(kv)
		require.NoError(t, err)
		unsealed, err := factory.ExternalAccountBindingDAO()
		require.NoError(t, err)
		require.ErrorIs(t, unsealed.Save(ctx, testBinding("", "kid-n")), ErrNoBindingKeySealer)
		_, err = unsealed.SaveIfAbsent(ctx, testBinding("", "kid-n"))
		require.ErrorIs(t, err, ErrNoBindingKeySealer)
		_, err = unsealed.(storage.BindingKeyOpener).OpenMACKey(ctx, binding)
		require.ErrorIs(t, err, ErrNoBindingKeySealer)
	})
	t.Run("no keyring or service context", func(t *testing.T) {
		_, err := NewKeyringKeySealer(nil, dektest.ServiceContext)
		require.ErrorIs(t, err, ErrNoKeyring)
		_, err = NewKeyringKeySealer(dektest.New(t), nil)
		require.ErrorIs(t, err, ErrNoKeyring)
	})
}
