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
	"crypto/x509"
	"sync"
	"testing"

	enclave "github.com/jeremyhahn/go-enclave"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// go-xkms#3264: review findings of the partly stored CA fix (#3240).

// passwordRootStores is a password-protected root CA's durable stores, so a
// test can build fresh instances over them as a restart does.
type passwordRootStores struct {
	identity Identity
	backend  xkms.Backend
	certs    certstore.CertStore
}

func newPasswordRootStores(t *testing.T, cn, password string) *passwordRootStores {
	t.Helper()
	backend, _ := newPKCS8CABackend(t)
	return &passwordRootStores{
		identity: passwordProtectedIdentity(t, rootIdentity(cn), password),
		backend:  backend,
		certs:    newInMemoryCertStore(t),
	}
}

func (p *passwordRootStores) instance(t *testing.T) *CA {
	t.Helper()
	parent, err := NewParentCA(&Params{
		Identity:           []Identity{p.identity},
		KeyStore:           p.backend,
		BackendForStore:    singleBackendFactory(p.backend),
		RevocationStore:    storage.NewMemory(),
		CertStore:          p.certs,
		RequireKeyPassword: true,
		UnloggedIssuance:   true,
	})
	require.NoError(t, err)
	c, ok := parent.(*CA)
	require.True(t, ok, "NewParentCA must return a *CA")
	return c
}

// TestCA_InitPreflightAndLoadReleaseKeyPasswords: the Init preflight and
// Load each open the root key with a freshly allocated locked password;
// repeating either leaves the process allocator's locked bytes where they
// started. Not parallel: it measures the process-wide allocator.
func TestCA_InitPreflightAndLoadReleaseKeyPasswords(t *testing.T) {
	ctx := context.Background()
	stores := newPasswordRootStores(t, "PW Preflight CA", "preflight-key-password")
	require.NoError(t, stores.instance(t).Init(ctx))

	alloc, err := enclave.ProcessAllocator()
	require.NoError(t, err)

	// Warm up once so lazily created state is not counted as a leak.
	require.ErrorIs(t, stores.instance(t).Init(ctx), ErrCAStateExists)
	require.NoError(t, stores.instance(t).Load(ctx))

	// The instances are built first: what is measured is the Init and Load
	// calls alone.
	const n = 10
	initialized, loaded := make([]*CA, n), make([]*CA, n)
	for i := 0; i < n; i++ {
		initialized[i], loaded[i] = stores.instance(t), stores.instance(t)
	}

	before := alloc.InUse()
	for i := 0; i < n; i++ {
		require.ErrorIs(t, initialized[i].Init(ctx), ErrCAStateExists)
	}
	afterInit := alloc.InUse()
	for i := 0; i < n; i++ {
		require.NoError(t, loaded[i].Load(ctx))
	}
	afterLoad := alloc.InUse()
	require.LessOrEqual(t, afterInit, before,
		"%d refused Init calls grew locked bytes from %d to %d", n, before, afterInit)
	require.LessOrEqual(t, afterLoad, afterInit,
		"%d Load calls grew locked bytes from %d to %d", n, afterInit, afterLoad)
}

// keyAccessError is a typed backend failure: Load must hand it back through
// errors.As, not only its text.
type keyAccessError struct{ cn string }

func (e *keyAccessError) Error() string { return "keystore unavailable for " + e.cn }

// cnFailingBackend fails Signer and GetKey for one key CN with err and
// delegates every other call.
type cnFailingBackend struct {
	xkms.Backend
	cn  string
	err error
}

func (b *cnFailingBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs.CN == b.cn {
		return nil, b.err
	}
	return b.Backend.Signer(ctx, attrs)
}

func (b *cnFailingBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs.CN == b.cn {
		return nil, b.err
	}
	return b.Backend.GetKey(ctx, attrs)
}

// TestCA_Load_KeyAccessFailureIsNotIncomplete: at each of Load's four CA key
// checks (root, issuing intermediate, other intermediate, TPM endorsement
// intermediate) a key the backend cannot read is ErrKeyRetrievalFailed
// carrying the backend's own error, never ErrCAIncomplete; a key the backend
// reports as not stored is ErrCAIncomplete and still carries its cause.
func TestCA_Load_KeyAccessFailureIsNotIncomplete(t *testing.T) {
	for _, cn := range []string{partialRootCN, partialIssuingCN, partialClusterCN, partialEndorseCN} {
		t.Run(cn, func(t *testing.T) {
			f := newPartialFixture(t, true)

			access := &keyAccessError{cn: cn}
			loaded := f.instance()
			failing := &cnFailingBackend{Backend: f.backend, cn: f.keyAttrs(t, cn).CN, err: access}
			loaded.keyStore = failing
			loaded.keystoreMap = map[types.StoreType]xkms.Backend{types.StoreSoftware: failing}
			err := loaded.Load(context.Background())
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrKeyRetrievalFailed)
			assert.NotErrorIs(t, err, ErrCAIncomplete)
			assert.NotErrorIs(t, err, ErrCertificateNotFound)
			var got *keyAccessError
			require.ErrorAs(t, err, &got, "the backend's error must be wrapped, not formatted")
			assert.Same(t, access, got)
			assert.False(t, loaded.IsInitialized())

			notFound := &errs.Detail{Err: backendpkg.ErrKeyNotFound, Detail: cn}
			missing := f.instance()
			failing = &cnFailingBackend{Backend: f.backend, cn: f.keyAttrs(t, cn).CN, err: notFound}
			missing.keyStore = failing
			missing.keystoreMap = map[types.StoreType]xkms.Backend{types.StoreSoftware: failing}
			err = missing.Load(context.Background())
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCAIncomplete)
			assert.ErrorIs(t, err, ErrKeyStoreRequired)
			assert.ErrorIs(t, err, backendpkg.ErrKeyNotFound)
			var detail *errs.Detail
			require.ErrorAs(t, err, &detail)
			assert.Same(t, notFound, detail)
		})
	}
}

// TestCA_Load_WrongKeyPasswordIsNotIncomplete: an intact CA opened with the
// wrong key password fails Load as a key access failure, never as a missing
// key.
func TestCA_Load_WrongKeyPasswordIsNotIncomplete(t *testing.T) {
	ctx := context.Background()
	stores := newPasswordRootStores(t, "PW Wrong Password CA", "right-key-password")
	require.NoError(t, stores.instance(t).Init(ctx))

	stores.identity = passwordProtectedIdentity(t, rootIdentity("PW Wrong Password CA"), "wrong-key-password")
	loaded := stores.instance(t)
	err := loaded.Load(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyRetrievalFailed)
	assert.NotErrorIs(t, err, ErrCAIncomplete)
	assert.NotErrorIs(t, err, ErrCertificateNotFound)
	assert.False(t, loaded.IsInitialized())
}

// TestCA_Load_LostEndorsementCertificateIsIncomplete: an established CA that
// lost only its TPM endorsement intermediate's certificate keeps that
// issuer's key, so Load reports ErrCAIncomplete and writes no new
// certificate. Provisioning stays for a hierarchy that never had the issuer
// (TestLoad_ProvisionsMissingEndorsementIntermediate).
func TestCA_Load_LostEndorsementCertificateIsIncomplete(t *testing.T) {
	f := newPartialFixture(t, true)
	f.deleteCert(t, partialEndorseCN)
	before := f.state(t)
	require.Empty(t, before.serials[partialEndorseCN])

	loaded := f.instance()
	err := loaded.Load(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCAIncomplete)
	assert.NotErrorIs(t, err, ErrCertificateNotFound)
	assert.Contains(t, err.Error(), partialEndorseCN)
	assert.False(t, loaded.IsInitialized())
	assert.Equal(t, before, f.state(t), "Load must not re-issue the endorsement certificate")
}

// TestCA_ConcurrentInitCreatesOneRoot: CA instances sharing the stores, each
// with its own mutex, call Init at once. Exactly one creates the CA, every
// other refuses with ErrCAStateExists, and the stored root certificate is
// the winner's.
func TestCA_ConcurrentInitCreatesOneRoot(t *testing.T) {
	f := newPartialFixture(t, false)
	const n = 8
	instances := make([]*CA, n)
	for i := range instances {
		instances[i] = f.instance()
	}

	results := make([]error, n)
	var start, done sync.WaitGroup
	start.Add(1)
	for i := range instances {
		done.Add(1)
		go func(i int) {
			defer done.Done()
			start.Wait()
			results[i] = instances[i].Init(context.Background())
		}(i)
	}
	start.Done()
	done.Wait()

	var winner *CA
	for i, err := range results {
		if err == nil {
			require.Nil(t, winner, "only one Init may create the CA")
			winner = instances[i]
			continue
		}
		assert.ErrorIs(t, err, ErrCAStateExists)
		assert.False(t, instances[i].IsInitialized())
	}
	require.NotNil(t, winner, "one Init must create the CA")
	stored, err := f.cs.GetCertificate(partialRootCN)
	require.NoError(t, err)
	assert.Equal(t, winner.rootCert.Raw, stored.Raw, "the stored root must be the one Init returned")
	require.NoError(t, f.instance().Load(context.Background()))
}

// TestCA_CreateRootRefusesStateStoredAfterPreflight: root creation refuses
// at the write boundary what another instance (in another process, past the
// Init lock) stored after this Init's preflight passed: a root key it would
// otherwise reuse, and a root certificate it would otherwise overwrite.
func TestCA_CreateRootRefusesStateStoredAfterPreflight(t *testing.T) {
	ctx := context.Background()

	t.Run("root key", func(t *testing.T) {
		f := newPartialFixture(t, true)
		for _, identity := range f.cfg.Identity {
			f.deleteCert(t, identity.Subject.CommonName)
		}
		before := f.state(t)

		err := f.instance().createRootCertificate(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrCAStateExists)
		assert.Equal(t, before, f.state(t), "no root certificate may be signed with another instance's key")
	})

	t.Run("root certificate under a pin", func(t *testing.T) {
		f := newPartialFixture(t, true)
		before := f.state(t)
		pub, err := x509.ParsePKIXPublicKey(before.rootPub)
		require.NoError(t, err)
		f.cfg.ExpectedRootSPKI, err = RootSPKIPin(pub)
		require.NoError(t, err)

		err = f.instance().createRootCertificate(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrCAStateExists)
		assert.Equal(t, before, f.state(t), "the stored root certificate must not be overwritten")
	})

	t.Run("key created by the backend's racing writer", func(t *testing.T) {
		f := newPartialFixture(t, false)
		c := f.instance()
		racing := &alreadyExistsBackend{Backend: f.backend}
		c.keyStore = racing
		c.keystoreMap = map[types.StoreType]xkms.Backend{types.StoreSoftware: racing}

		err := c.createRootCertificate(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrCAStateExists)
		assert.ErrorIs(t, err, backendpkg.ErrKeyAlreadyExists)
		assert.Empty(t, f.state(t).serials[partialRootCN])
	})
}

// alreadyExistsBackend reports every key generation as lost to a writer
// that created the key first.
type alreadyExistsBackend struct {
	xkms.Backend
}

func (b *alreadyExistsBackend) GenerateRSA(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, backendpkg.ErrKeyAlreadyExists
}

func (b *alreadyExistsBackend) GenerateECDSA(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, backendpkg.ErrKeyAlreadyExists
}

func (b *alreadyExistsBackend) GenerateEd25519(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, backendpkg.ErrKeyAlreadyExists
}
