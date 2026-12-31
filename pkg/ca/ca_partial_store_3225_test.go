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
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// =============================================================================
// go-xkms#3225 -- a CA stored in part is neither "not found" nor re-created
// =============================================================================
//
// Load reported ErrCertificateNotFound both for an empty store and for a CA
// stored only in part, and the start-up path answers that error with Init,
// which then created the root again over the stored material. Load reports
// ErrCAIncomplete for a partial store (a missing key as well, which also
// satisfies ErrKeyStoreRequired), and Init refuses with ErrCAStateExists
// when any configured certificate or the root key is stored. A store Init
// cannot read refuses it too, and a refused Init writes nothing. A store
// holding keys but no configured certificate is the one state Load still
// reads as ErrCertificateNotFound; with the root key among them, Init
// refuses it.

const (
	storeRootCN       = "Test Root CA"
	storeIssuingCN    = "Test Platform CA"
	storeClusterCN    = "Test Cluster CA"
	partialStoreLabel = "go-xkms#3225"
)

// newPartialStoreCA builds an uninitialized hierarchical CA (root, issuing
// platform intermediate and a sibling cluster intermediate) over the given
// durable backend and certificate store, the way a restart builds one.
func newPartialStoreCA(t *testing.T, backend xkms.Backend, cs certstore.CertStore) *CA {
	t.Helper()
	got, err := NewHierarchicalCA(&MultiIdentityParams{
		UnloggedIssuance: true,
		Config:           clusterTestConfig(),
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		CertStore:        cs,
	})
	require.NoError(t, err)
	concrete, ok := got.(*CA)
	require.True(t, ok)
	return concrete
}

// caKeyAttrs returns the key attributes of the configured identity cn.
func caKeyAttrs(t *testing.T, c *CA, cn string) *types.KeyAttributes {
	t.Helper()
	for i := range c.config.Identity {
		id := &c.config.Identity[i]
		if id.Subject.CommonName != cn {
			continue
		}
		attrs, err := c.getCAKeyAttributes(context.Background(), id)
		require.NoError(t, err)
		return attrs
	}
	t.Fatalf("no configured identity %q", cn)
	return nil
}

// deleteCAKey removes the stored key of the configured identity cn.
func deleteCAKey(t *testing.T, c *CA, backend xkms.Backend, cn string) {
	t.Helper()
	require.NoError(t, backend.DeleteKey(context.Background(), caKeyAttrs(t, c, cn)))
}

// storeSnapshot records, for every configured identity, its stored
// certificate (nil when absent) and its stored public key (nil when absent).
type storeSnapshot struct {
	certs map[string][]byte
	keys  map[string][]byte
}

func snapshotStore(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) storeSnapshot {
	t.Helper()
	snap := storeSnapshot{certs: map[string][]byte{}, keys: map[string][]byte{}}
	for _, identity := range c.config.Identity {
		cn := identity.Subject.CommonName
		cert, err := cs.GetCertificate(cn)
		if err == nil {
			snap.certs[cn] = cert.Raw
		} else {
			require.True(t, qrdbsdk.IsDAONotFound(err), "certificate %q: %v", cn, err)
			snap.certs[cn] = nil
		}
		key, err := backend.GetKey(context.Background(), caKeyAttrs(t, c, cn))
		if err != nil {
			require.ErrorIs(t, err, backendpkg.ErrKeyNotFound, "key %q", cn)
			snap.keys[cn] = nil
			continue
		}
		signer, ok := key.(crypto.Signer)
		require.True(t, ok, "key %q is not a crypto.Signer", cn)
		pub, err := x509.MarshalPKIXPublicKey(signer.Public())
		require.NoError(t, err)
		snap.keys[cn] = pub
	}
	return snap
}

func TestCA_PartialStore_LoadAndInit_3225(t *testing.T) {
	tests := []struct {
		name string
		// damage removes part of a fully initialized CA from the stores.
		damage func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore)
		// keyMissing marks a state whose missing part is a key: Load's
		// ErrCAIncomplete then also satisfies ErrKeyStoreRequired.
		keyMissing bool
	}{
		{
			name: "root certificate without its key",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				deleteCAKey(t, c, backend, storeRootCN)
			},
			keyMissing: true,
		},
		{
			name: "intermediates without the root certificate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				require.NoError(t, cs.DeleteCertificate(storeRootCN))
				deleteCAKey(t, c, backend, storeRootCN)
			},
		},
		{
			name: "root without the issuing intermediate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				require.NoError(t, cs.DeleteCertificate(storeIssuingCN))
			},
		},
		{
			name: "root and issuing intermediate without another configured intermediate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				require.NoError(t, cs.DeleteCertificate(storeClusterCN))
			},
		},
		{
			name: "the issuing intermediate key missing",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				deleteCAKey(t, c, backend, storeIssuingCN)
			},
			keyMissing: true,
		},
		{
			name: "another intermediate key missing",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				deleteCAKey(t, c, backend, storeClusterCN)
			},
			keyMissing: true,
		},
		{
			name: "the TPM endorsement intermediate key missing",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				endorsement := c.config.EndorsementIdentity()
				require.NotNil(t, endorsement, "the fixture must configure a TPM endorsement intermediate")
				deleteCAKey(t, c, backend, endorsement.Subject.CommonName)
			},
			keyMissing: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			backend, cs := newB9Backend(t)

			first := newPartialStoreCA(t, backend, cs)
			require.NoError(t, first.Init(ctx))

			tc.damage(t, first, backend, cs)

			restarted := newPartialStoreCA(t, backend, cs)
			err := restarted.Load(ctx)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCAIncomplete, "%s: Load must name the partial state", partialStoreLabel)
			if tc.keyMissing {
				assert.ErrorIs(t, err, ErrKeyStoreRequired, "%s: a missing key keeps its cause", partialStoreLabel)
			}
			assert.NotErrorIs(t, err, ErrCertificateNotFound,
				"%s: a CA stored in part must not read as an empty store", partialStoreLabel)

			before := snapshotStore(t, restarted, backend, cs)
			err = restarted.Init(ctx)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCAStateExists, "%s: Init must refuse over stored CA material", partialStoreLabel)
			assert.False(t, restarted.IsInitialized())

			// Init wrote nothing: every configured certificate and key is
			// the one it found, and an absent one stays absent.
			after := snapshotStore(t, restarted, backend, cs)
			assert.Equal(t, before.certs, after.certs, "Init must write no certificate over a partly stored CA")
			assert.Equal(t, before.keys, after.keys, "Init must create or replace no key over a partly stored CA")
		})
	}
}

// TestCA_PartialStore_RootKeyWithoutCertificates_3225 covers a store holding
// every CA key and no certificate of any configured identity. Load finds the
// root key with no certificate and reports ErrCAIncomplete, not
// ErrCertificateNotFound (go-xkms#3264); Init, if called anyway, sees the
// stored root key, refuses with ErrCAStateExists naming it, and writes
// nothing: the root key stays and no certificate is stored.
func TestCA_PartialStore_RootKeyWithoutCertificates_3225(t *testing.T) {
	ctx := context.Background()
	backend, cs := newB9Backend(t)

	first := newPartialStoreCA(t, backend, cs)
	require.NoError(t, first.Init(ctx))
	require.Greater(t, len(first.config.Identity), 3, "the fixture must configure more than root, platform and cluster")
	for _, identity := range first.config.Identity {
		require.NoError(t, cs.DeleteCertificate(identity.Subject.CommonName))
	}

	restarted := newPartialStoreCA(t, backend, cs)
	before := snapshotStore(t, restarted, backend, cs)
	for cn, cert := range before.certs {
		require.Nil(t, cert, "certificate %q must be absent from the state under test", cn)
	}
	require.NotNil(t, before.keys[storeRootCN], "the root key must remain stored")

	err := restarted.Load(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCAIncomplete)
	assert.NotErrorIs(t, err, ErrCertificateNotFound)

	err = restarted.Init(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCAStateExists, "%s: Init must refuse over a stored root key", partialStoreLabel)
	assert.Contains(t, err.Error(), "root key")
	assert.False(t, restarted.IsInitialized())

	after := snapshotStore(t, restarted, backend, cs)
	assert.Equal(t, before.certs, after.certs, "Init must store no certificate over a stored root key")
	assert.Equal(t, before.keys, after.keys, "Init must create or replace no key over a stored root key")
}

// TestCA_PartialStore_IntermediateKeysOnly_3225 covers a store holding only
// intermediate keys: no certificate and no root key. Load reads it as an
// empty store (no configured certificate is stored), and Init then builds
// the CA: it reuses each stored intermediate key (the issuing, cluster and
// TPM endorsement intermediates alike), never replacing it, and a later
// Load reads the CA back whole.
func TestCA_PartialStore_IntermediateKeysOnly_3225(t *testing.T) {
	ctx := context.Background()
	backend, cs := newB9Backend(t)

	first := newPartialStoreCA(t, backend, cs)
	require.NoError(t, first.Init(ctx))
	for _, identity := range first.config.Identity {
		require.NoError(t, cs.DeleteCertificate(identity.Subject.CommonName))
	}
	deleteCAKey(t, first, backend, storeRootCN)

	restarted := newPartialStoreCA(t, backend, cs)
	before := snapshotStore(t, restarted, backend, cs)
	require.Nil(t, before.keys[storeRootCN])
	intermediates := restarted.config.IntermediateIdentities()
	require.NotNil(t, restarted.config.EndorsementIdentity(), "the fixture must configure a TPM endorsement intermediate")
	require.Len(t, intermediates, len(restarted.config.Identity)-1)
	for _, identity := range intermediates {
		require.NotNil(t, before.keys[identity.Subject.CommonName], "intermediate key %q must remain stored", identity.Subject.CommonName)
	}

	err := restarted.Load(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertificateNotFound)

	require.NoError(t, restarted.Init(ctx))
	after := snapshotStore(t, restarted, backend, cs)
	for _, identity := range intermediates {
		cn := identity.Subject.CommonName
		assert.Equal(t, before.keys[cn], after.keys[cn], "Init must not replace the stored intermediate key %q", cn)
		cert, err := cs.GetCertificate(cn)
		require.NoError(t, err)
		pub, err := x509.MarshalPKIXPublicKey(cert.PublicKey)
		require.NoError(t, err)
		assert.Equal(t, after.keys[cn], pub, "the %q certificate must certify its stored key", cn)
	}

	require.NoError(t, newPartialStoreCA(t, backend, cs).Load(ctx))
}

// unreadableCertStore fails every certificate lookup with err: the store
// cannot tell whether a certificate exists.
type unreadableCertStore struct {
	certstore.CertStore
	err error
}

func (u *unreadableCertStore) GetCertificate(string) (*x509.Certificate, error) {
	return nil, u.err
}

// unreadableKeyBackend fails key lookups with err: the backend cannot tell
// whether a key exists. With cn empty every lookup fails; with cn set only
// the lookup of the key whose attributes name cn fails, and every other
// lookup reaches the wrapped backend.
type unreadableKeyBackend struct {
	xkms.Backend
	err error
	cn  string
}

func (u *unreadableKeyBackend) fails(attrs *types.KeyAttributes) bool {
	return u.cn == "" || (attrs != nil && attrs.CN == u.cn)
}

func (u *unreadableKeyBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if u.fails(attrs) {
		return nil, u.err
	}
	return u.Backend.GetKey(ctx, attrs)
}

func (u *unreadableKeyBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if u.fails(attrs) {
		return nil, u.err
	}
	return u.Backend.Signer(ctx, attrs)
}

// TestCA_PartialStore_UnreadableStoreFailsClosed_3225 proves Init and Load
// fail closed when a store cannot be read: a lookup failure other than "not
// found" is never taken for an absent certificate or key, so Init refuses
// and writes nothing, and Load does not report an empty store.
func TestCA_PartialStore_UnreadableStoreFailsClosed_3225(t *testing.T) {
	injected := errors.New("injected store read failure")

	t.Run("certificate store", func(t *testing.T) {
		ctx := context.Background()
		backend, cs := newB9Backend(t)
		broken := &unreadableCertStore{CertStore: cs, err: injected}

		c := newPartialStoreCA(t, backend, broken)
		err := c.Load(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, injected)
		assert.NotErrorIs(t, err, ErrCertificateNotFound, "an unreadable store must not read as an empty store")

		err = c.Init(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, injected)
		assert.NotErrorIs(t, err, ErrCertificateNotFound)
		assert.False(t, c.IsInitialized())

		after := snapshotStore(t, c, backend, cs)
		for cn, cert := range after.certs {
			assert.Nil(t, cert, "Init must store no certificate %q over an unreadable store", cn)
		}
		for cn, key := range after.keys {
			assert.Nil(t, key, "Init must create no key %q over an unreadable store", cn)
		}
	})

	t.Run("key backend", func(t *testing.T) {
		ctx := context.Background()
		backend, cs := newB9Backend(t)
		broken := &unreadableKeyBackend{Backend: backend, err: injected}

		c := newPartialStoreCA(t, broken, cs)
		err := c.Init(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrKeyRetrievalFailed)
		assert.Contains(t, err.Error(), injected.Error())
		assert.False(t, c.IsInitialized())

		after := snapshotStore(t, c, backend, cs)
		for cn, cert := range after.certs {
			assert.Nil(t, cert, "Init must store no certificate %q when the key backend cannot be read", cn)
		}
		for cn, key := range after.keys {
			assert.Nil(t, key, "Init must create no key %q when the key backend cannot be read", cn)
		}
	})

	t.Run("key backend under a stored CA", func(t *testing.T) {
		ctx := context.Background()
		backend, cs := newB9Backend(t)
		require.NoError(t, newPartialStoreCA(t, backend, cs).Init(ctx))
		broken := &unreadableKeyBackend{Backend: backend, err: injected}

		c := newPartialStoreCA(t, broken, cs)
		before := snapshotStore(t, c, backend, cs)
		err := c.Load(ctx)
		require.Error(t, err)
		assert.ErrorIs(t, err, ErrKeyRetrievalFailed, "an unreadable key backend must not read as a missing key")
		assert.Contains(t, err.Error(), injected.Error())
		assert.NotErrorIs(t, err, ErrCAIncomplete, "an unreadable key backend must not read as a partly stored CA")
		assert.NotErrorIs(t, err, ErrKeyStoreRequired)
		assert.NotErrorIs(t, err, ErrCertificateNotFound)
		assert.False(t, c.IsInitialized())

		after := snapshotStore(t, c, backend, cs)
		assert.Equal(t, before, after, "Load must write nothing when the key backend cannot be read")
	})

	// Only the key of one intermediate is unreadable: Load passes the root
	// key and every other intermediate, and reports the unreadable one as a
	// retrieval failure, never as a missing key or a partly stored CA.
	t.Run("one intermediate key unreadable under a stored CA", func(t *testing.T) {
		endorsement := clusterTestConfig().EndorsementIdentity()
		require.NotNil(t, endorsement, "the fixture must configure a TPM endorsement intermediate")
		for _, cn := range []string{storeIssuingCN, storeClusterCN, endorsement.Subject.CommonName} {
			t.Run(cn, func(t *testing.T) {
				ctx := context.Background()
				backend, cs := newB9Backend(t)
				require.NoError(t, newPartialStoreCA(t, backend, cs).Init(ctx))
				broken := &unreadableKeyBackend{Backend: backend, err: injected, cn: cn}

				c := newPartialStoreCA(t, broken, cs)
				attrs := caKeyAttrs(t, c, cn)
				require.Equal(t, cn, attrs.CN, "the injected failure must select the %q key", cn)
				require.NotEqual(t, cn, caKeyAttrs(t, c, storeRootCN).CN)

				before := snapshotStore(t, c, backend, cs)
				err := c.Load(ctx)
				require.Error(t, err)
				assert.ErrorIs(t, err, ErrKeyRetrievalFailed, "an unreadable %q key must not read as a missing key", cn)
				assert.Contains(t, err.Error(), injected.Error())
				assert.Contains(t, err.Error(), cn, "the failure must name the unreadable intermediate")
				assert.NotErrorIs(t, err, ErrCAIncomplete, "an unreadable key must not read as a partly stored CA")
				assert.NotErrorIs(t, err, ErrKeyStoreRequired)
				assert.NotErrorIs(t, err, ErrCertificateNotFound)
				assert.False(t, c.IsInitialized())

				after := snapshotStore(t, c, backend, cs)
				assert.Equal(t, before, after, "Load must write nothing when the %q key cannot be read", cn)

				// The same stores read back whole once the key is readable.
				require.NoError(t, newPartialStoreCA(t, backend, cs).Load(ctx))
			})
		}
	})
}

// TestCA_EmptyStore_LoadNotFoundThenInit_3225 is the unchanged case: an
// empty store is ErrCertificateNotFound from Load, and Init then creates
// the CA, which a later Load reads back.
func TestCA_EmptyStore_LoadNotFoundThenInit_3225(t *testing.T) {
	ctx := context.Background()
	backend, cs := newB9Backend(t)

	c := newPartialStoreCA(t, backend, cs)
	err := c.Load(ctx)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertificateNotFound)
	assert.NotErrorIs(t, err, ErrCAIncomplete)

	require.NoError(t, c.Init(ctx))
	assert.True(t, c.IsInitialized())

	restarted := newPartialStoreCA(t, backend, cs)
	require.NoError(t, restarted.Load(ctx))
}

// TestCA_Init_RefusesOverCompleteStore_3225 proves Init on a second
// instance over a fully stored CA refuses rather than minting a new root,
// and leaves every certificate and key as it was.
func TestCA_Init_RefusesOverCompleteStore_3225(t *testing.T) {
	ctx := context.Background()
	backend, cs := newB9Backend(t)

	require.NoError(t, newPartialStoreCA(t, backend, cs).Init(ctx))

	second := newPartialStoreCA(t, backend, cs)
	before := snapshotStore(t, second, backend, cs)
	err := second.Init(ctx)
	require.ErrorIs(t, err, ErrCAStateExists)

	after := snapshotStore(t, second, backend, cs)
	assert.Equal(t, before, after)
}
