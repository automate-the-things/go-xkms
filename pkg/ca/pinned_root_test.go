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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pinnedRootStores is the durable state of one deployment: the key store
// survives a wipe of the certificate records when the key lives outside the
// data directory, so the tests keep them apart.
type pinnedRootStores struct {
	keys  storage.Backend
	certs certstore.CertStore
}

func newPinnedRootStores(t *testing.T) *pinnedRootStores {
	t.Helper()
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	return &pinnedRootStores{keys: storage.NewMemory(), certs: cs}
}

// wipeCertificates models a data wipe that loses every certificate record
// but not the key, which a key store outside the data directory still holds.
func (s *pinnedRootStores) wipeCertificates(t *testing.T) {
	t.Helper()
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	s.certs = cs
}

func (s *pinnedRootStores) keyNames(t *testing.T) []string {
	t.Helper()
	names, err := s.keys.List(context.Background(), "")
	require.NoError(t, err)
	return names
}

// newPinnedRootCA builds a root-only CA over the stores, with the given pin
// (empty: no pin).
func newPinnedRootCA(t *testing.T, s *pinnedRootStores, pin string) *CA {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: s.keys})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)

	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Pinned Root CA"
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

// otherKeyPin is the pin of a key the deployment never held.
func otherKeyPin(t *testing.T) string {
	t.Helper()
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pin, err := RootSPKIPin(other.Public())
	require.NoError(t, err)
	return pin
}

func requireRootMismatch(t *testing.T, err error, wantPin string) *RootMismatchError {
	t.Helper()
	require.Error(t, err)
	var mismatch *RootMismatchError
	require.True(t, errors.As(err, &mismatch), "want a RootMismatchError, got %v", err)
	assert.Equal(t, wantPin, mismatch.Expected)
	return mismatch
}

// A pinned root is never generated: on an empty store the start fails and
// nothing is written, neither a key nor a certificate.
func TestInit_PinnedRootNeverGenerates(t *testing.T) {
	stores := newPinnedRootStores(t)
	pin := otherKeyPin(t)
	c := newPinnedRootCA(t, stores, pin)

	err := c.Init(context.Background())
	mismatch := requireRootMismatch(t, err, pin)
	assert.Empty(t, mismatch.Actual, "no root key exists, so there is no actual pin")
	assert.False(t, c.IsInitialized())

	assert.Empty(t, stores.keyNames(t), "a pinned root must never be generated")
	_, err = stores.certs.GetCertificate("Pinned Root CA")
	assert.Error(t, err, "no root certificate may be stored")
}

// A root key that is present but is not the pinned one is refused before any
// certificate is written; the pinned key itself is accepted and re-signs the
// same public key.
func TestInit_PinnedRootRefusesAnotherKey(t *testing.T) {
	stores := newPinnedRootStores(t)
	first := newPinnedRootCA(t, stores, "")
	require.NoError(t, first.Init(context.Background()))
	firstRoot, err := first.CACertificate()
	require.NoError(t, err)
	keysBefore := stores.keyNames(t)
	require.NotEmpty(t, keysBefore)

	stores.wipeCertificates(t)
	wrongPin := otherKeyPin(t)
	refused := newPinnedRootCA(t, stores, wrongPin)
	err = refused.Init(context.Background())
	mismatch := requireRootMismatch(t, err, wrongPin)
	rightPin, pinErr := RootSPKIPin(firstRoot.PublicKey)
	require.NoError(t, pinErr)
	assert.Equal(t, rightPin, mismatch.Actual)
	assert.False(t, refused.IsInitialized())
	assert.ElementsMatch(t, keysBefore, stores.keyNames(t), "the key store must be unchanged")
	_, err = stores.certs.GetCertificate("Pinned Root CA")
	assert.Error(t, err, "no root certificate may be stored")

	accepted := newPinnedRootCA(t, stores, rightPin)
	require.NoError(t, accepted.Init(context.Background()))
	newRoot, err := accepted.CACertificate()
	require.NoError(t, err)
	assert.Equal(t, firstRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo)
	assert.ElementsMatch(t, keysBefore, stores.keyNames(t), "the pinned key is reused, not regenerated")
}

// Load refuses a stored root certificate whose key is not the pinned one, and
// accepts the pinned root.
func TestLoad_PinnedRootRefusesAnotherCertificate(t *testing.T) {
	stores := newPinnedRootStores(t)
	first := newPinnedRootCA(t, stores, "")
	require.NoError(t, first.Init(context.Background()))
	root, err := first.CACertificate()
	require.NoError(t, err)

	wrongPin := otherKeyPin(t)
	refused := newPinnedRootCA(t, stores, wrongPin)
	err = refused.Load(context.Background())
	requireRootMismatch(t, err, wrongPin)
	assert.False(t, refused.IsInitialized())

	rightPin, err := RootSPKIPin(root.PublicKey)
	require.NoError(t, err)
	accepted := newPinnedRootCA(t, stores, rightPin)
	require.NoError(t, accepted.Load(context.Background()))
	assert.True(t, accepted.IsInitialized())
}

func TestValidateExpectedRootSPKI(t *testing.T) {
	assert.NoError(t, ValidateExpectedRootSPKI(""))
	assert.NoError(t, ValidateExpectedRootSPKI(otherKeyPin(t)))
	for _, bad := range []string{"abc", "zz" + otherKeyPin(t)[2:], otherKeyPin(t) + "00"} {
		err := ValidateExpectedRootSPKI(bad)
		assert.ErrorIs(t, err, ErrInvalidConfig, "pin %q", bad)
	}
}

// A pin does not open Init over a stored certificate: with the root
// certificate still stored, Init refuses with ErrCAStateExists even when the
// stored root key is the pinned one, and writes nothing (go-xkms#3225).
func TestInit_PinnedRootWithStoredCertificateRefused(t *testing.T) {
	stores := newPinnedRootStores(t)
	first := newPinnedRootCA(t, stores, "")
	require.NoError(t, first.Init(context.Background()))
	firstRoot, err := first.CACertificate()
	require.NoError(t, err)
	keysBefore := stores.keyNames(t)

	rightPin, err := RootSPKIPin(firstRoot.PublicKey)
	require.NoError(t, err)
	again := newPinnedRootCA(t, stores, rightPin)
	err = again.Init(context.Background())
	require.ErrorIs(t, err, ErrCAStateExists)
	var mismatch *RootMismatchError
	assert.False(t, errors.As(err, &mismatch), "a stored certificate is refused as stored state, not as a pin mismatch")
	assert.False(t, again.IsInitialized())
	assert.ElementsMatch(t, keysBefore, stores.keyNames(t), "the key store must be unchanged")
	stored, err := stores.certs.GetCertificate("Pinned Root CA")
	require.NoError(t, err)
	assert.Equal(t, firstRoot.Raw, stored.Raw, "the stored root certificate must be unchanged")
}
