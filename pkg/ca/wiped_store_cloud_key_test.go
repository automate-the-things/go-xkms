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

package ca

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// cloudKeyModel is a cloud key store as the CA sees it: the key lives in the
// cloud (remote) and survives a wipe of the data directory, which loses its
// metadata record (records). It finds a key with no record, as the Azure and
// GCP backends do: they read the owner from the cloud key itself. With
// needsRecord it answers ErrKeyNotFound for a key with no record until
// AdoptKey writes the record again, as the AWS backend does.
type cloudKeyModel struct {
	types.KeyProvider // the remote key store

	needsRecord bool

	mu        sync.Mutex
	records   map[string]bool
	generated int
	adopted   int
}

var _ types.KeyAdopter = (*cloudKeyModel)(nil)

func newCloudKeyModel(t *testing.T) *cloudKeyModel {
	t.Helper()
	remote, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	return &cloudKeyModel{KeyProvider: remote, records: map[string]bool{}}
}

// newRecordKeyModel is a cloudKeyModel that finds a key only through its
// metadata record.
func newRecordKeyModel(t *testing.T) *cloudKeyModel {
	t.Helper()
	m := newCloudKeyModel(t)
	m.needsRecord = true
	return m
}

func (m *cloudKeyModel) hasRecord(cn string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.records[cn]
}

// wipe loses every metadata record; the remote keys stay.
func (m *cloudKeyModel) wipe() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records = map[string]bool{}
}

func (m *cloudKeyModel) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := m.KeyProvider.GenerateKey(ctx, attrs)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[attrs.CN] = true
	m.generated++
	return key, nil
}

func (m *cloudKeyModel) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if m.needsRecord && !m.hasRecord(attrs.CN) {
		return nil, fmt.Errorf("cloud: no metadata record for %q: %w", attrs.CN, backendpkg.ErrKeyNotFound)
	}
	return m.KeyProvider.GetKey(ctx, attrs)
}

func (m *cloudKeyModel) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if m.needsRecord && !m.hasRecord(attrs.CN) {
		return nil, fmt.Errorf("cloud: no metadata record for %q: %w", attrs.CN, backendpkg.ErrKeyNotFound)
	}
	return m.KeyProvider.Signer(ctx, attrs)
}

func (m *cloudKeyModel) AdoptKey(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) error {
	if m.hasRecord(attrs.CN) {
		return nil
	}
	key, err := m.KeyProvider.GetKey(ctx, attrs)
	if err != nil {
		return err
	}
	// As the cloud backends do, the expected key is checked before the
	// record is written, so a refused key is never claimed.
	if expected != nil {
		signer, ok := key.(crypto.Signer)
		want, comparable := expected.(interface{ Equal(crypto.PublicKey) bool })
		if !ok || !comparable || !want.Equal(signer.Public()) {
			return fmt.Errorf("cloud: %q is not the expected key", attrs.CN)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.records[attrs.CN] = true
	m.adopted++
	return nil
}

// newCloudRootCA builds a root-only CA whose root key is held externally in
// the cloud model, over the given certificate stores.
func newCloudRootCA(t *testing.T, model *cloudKeyModel, s *pinnedRootStores, pin string) *CA {
	t.Helper()
	backend, err := xkms.New(&xkms.BackendConfig{Backend: model, CertStorage: storage.NewMemory()})
	require.NoError(t, err)

	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Cloud Root CA"
	config.Identity[0].Keys[0].Custody = types.KeyCustodyModeExternal
	config.ExpectedRootSPKI = pin

	caIface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           config,
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        s.certs,
	})
	require.NoError(t, err)
	concrete, ok := caIface.(*CA)
	require.True(t, ok)
	return concrete
}

// TestInit_WipedStoreKeepsCloudKey: after a wipe that loses the key's record
// and every certificate, Init over a backend that needs the record adopts the
// root key the cloud still holds and re-signs the same public key; with no
// remote key either, Init generates one. A backend that finds the key with no
// record gives it back only under its pin.
func TestInit_WipedStoreKeepsCloudKey(t *testing.T) {
	t.Run("remote key adopted", func(t *testing.T) {
		model := newRecordKeyModel(t)
		stores := newPinnedRootStores(t)
		first := newCloudRootCA(t, model, stores, "")
		require.NoError(t, first.Init(context.Background()))
		firstRoot, err := first.CACertificate()
		require.NoError(t, err)
		require.Equal(t, 1, model.generated)

		model.wipe()
		stores.wipeCertificates(t)

		again := newCloudRootCA(t, model, stores, "")
		require.NoError(t, again.Init(context.Background()))
		newRoot, err := again.CACertificate()
		require.NoError(t, err)
		assert.Equal(t, firstRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo, "the root public key must be unchanged")
		assert.Equal(t, 1, model.generated, "no second root key may be created")
		assert.Equal(t, 1, model.adopted)
	})

	t.Run("remote key adopted under a pin", func(t *testing.T) {
		model := newRecordKeyModel(t)
		stores := newPinnedRootStores(t)
		first := newCloudRootCA(t, model, stores, "")
		require.NoError(t, first.Init(context.Background()))
		firstRoot, err := first.CACertificate()
		require.NoError(t, err)
		pin, err := RootSPKIPin(firstRoot.PublicKey)
		require.NoError(t, err)

		model.wipe()
		stores.wipeCertificates(t)

		pinned := newCloudRootCA(t, model, stores, pin)
		require.NoError(t, pinned.Init(context.Background()))
		newRoot, err := pinned.CACertificate()
		require.NoError(t, err)
		assert.Equal(t, firstRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo)
		assert.Equal(t, 1, model.generated)
		assert.Equal(t, 1, model.adopted)
	})

	// A pinned root whose record was lost is checked against the pin by the
	// adopter before the record is written: a remote key that does not match
	// the pin is refused and left unclaimed (go-xkms#3292 review round 7).
	t.Run("remote key under another pin refused unclaimed", func(t *testing.T) {
		model := newRecordKeyModel(t)
		stores := newPinnedRootStores(t)
		first := newCloudRootCA(t, model, stores, "")
		require.NoError(t, first.Init(context.Background()))

		other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		require.NoError(t, err)
		otherPin, err := RootSPKIPin(other.Public())
		require.NoError(t, err)

		model.wipe()
		stores.wipeCertificates(t)

		pinned := newCloudRootCA(t, model, stores, otherPin)
		require.Error(t, pinned.Init(context.Background()))
		assert.Equal(t, 0, model.adopted, "a key that fails the pin was adopted")
		assert.False(t, model.hasRecord("Cloud Root CA"), "a key that fails the pin got its record back")
		assert.Equal(t, 1, model.generated, "no second root key may be created")
	})

	t.Run("key found with no record refused without a pin", func(t *testing.T) {
		model := newCloudKeyModel(t)
		stores := newPinnedRootStores(t)
		require.NoError(t, newCloudRootCA(t, model, stores, "").Init(context.Background()))

		model.wipe()
		stores.wipeCertificates(t)

		err := newCloudRootCA(t, model, stores, "").Init(context.Background())
		require.ErrorIs(t, err, ErrCAStateExists)
		assert.Equal(t, 1, model.generated, "no second root key may be created")
		assert.Equal(t, 0, model.adopted)
	})

	t.Run("key found with no record used under its pin", func(t *testing.T) {
		model := newCloudKeyModel(t)
		stores := newPinnedRootStores(t)
		first := newCloudRootCA(t, model, stores, "")
		require.NoError(t, first.Init(context.Background()))
		firstRoot, err := first.CACertificate()
		require.NoError(t, err)
		pin, err := RootSPKIPin(firstRoot.PublicKey)
		require.NoError(t, err)

		model.wipe()
		stores.wipeCertificates(t)

		pinned := newCloudRootCA(t, model, stores, pin)
		require.NoError(t, pinned.Init(context.Background()))
		newRoot, err := pinned.CACertificate()
		require.NoError(t, err)
		assert.Equal(t, firstRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo)
		assert.Equal(t, 1, model.generated)
	})

	t.Run("no remote key generates", func(t *testing.T) {
		model := newCloudKeyModel(t)
		stores := newPinnedRootStores(t)
		c := newCloudRootCA(t, model, stores, "")
		require.NoError(t, c.Init(context.Background()))
		assert.Equal(t, 1, model.generated, "a first start still generates the root key")
		assert.Equal(t, 0, model.adopted)
	})
}
