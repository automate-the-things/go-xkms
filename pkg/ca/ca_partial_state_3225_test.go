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
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// go-xkms#3225: a partly stored CA is not an empty store. Load reports each
// partial state with ErrCAIncomplete (never ErrCertificateNotFound), and
// Init refuses with ErrCAStateExists over any stored certificate of a
// configured identity or the root key, writing nothing.

const (
	partialRootCN     = "Test Root CA"
	partialIssuingCN  = "Test Platform CA"
	partialClusterCN  = "Test Cluster CA"
	partialEndorseCN  = "TPM Endorsement CA"
	partialStateNotes = "a partly stored CA must not be reported as an empty store"
)

// partialFixture holds the durable stores of a CA hierarchy (root, issuing
// platform intermediate, TPM endorsement intermediate, cluster
// intermediate) so each test can remove parts of it and run Load or Init
// on a fresh *CA over what remains.
type partialFixture struct {
	cfg     *MultiIdentityCAConfig
	backend xkms.Backend
	cs      certstore.CertStore
}

// newPartialFixture returns empty stores for clusterTestConfig, initialized
// through Init when initialize is true.
func newPartialFixture(t *testing.T, initialize bool) *partialFixture {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	cs, err := certstore.New(&certstore.Config{DAOs: testutil.NewMemoryDAOFactory()})
	require.NoError(t, err)
	f := &partialFixture{cfg: clusterTestConfig(), backend: backend, cs: cs}
	require.Equal(t, partialEndorseCN, f.cfg.EndorsementIdentity().Subject.CommonName)
	if initialize {
		require.NoError(t, f.instance().Init(context.Background()))
	}
	return f
}

// instance is a fresh *CA over the fixture's stores, as a restart builds.
func (f *partialFixture) instance() *CA {
	return &CA{
		config:           f.cfg,
		keyStore:         f.backend,
		keystoreMap:      map[types.StoreType]xkms.Backend{types.StoreSoftware: f.backend},
		certStore:        f.cs,
		revocationStore:  storage.NewMemory(),
		unloggedIssuance: true,
		revocations:      make(map[string]*RevocationInfo),
		serialGen:        NewSerialGenerator(NewMemoryStorage()),
		profiles:         NewDefaultProfileRegistry(),
	}
}

func (f *partialFixture) keyAttrs(t *testing.T, cn string) *types.KeyAttributes {
	t.Helper()
	for i := range f.cfg.Identity {
		if f.cfg.Identity[i].Subject.CommonName == cn {
			attrs, err := f.instance().getCAKeyAttributes(context.Background(), &f.cfg.Identity[i])
			require.NoError(t, err)
			return attrs
		}
	}
	t.Fatalf("no configured identity %q", cn)
	return nil
}

func (f *partialFixture) deleteCert(t *testing.T, cn string) {
	t.Helper()
	require.NoError(t, f.cs.DeleteCertificate(cn))
}

func (f *partialFixture) deleteKey(t *testing.T, cn string) {
	t.Helper()
	require.NoError(t, f.backend.DeleteKey(context.Background(), f.keyAttrs(t, cn)))
}

// storedState records, for every configured identity, the stored
// certificate's serial (empty when absent), and the root key's public key
// (nil when absent).
type storedState struct {
	serials map[string]string
	rootPub []byte
}

func (f *partialFixture) state(t *testing.T) storedState {
	t.Helper()
	st := storedState{serials: map[string]string{}}
	for _, identity := range f.cfg.Identity {
		cn := identity.Subject.CommonName
		cert, err := f.cs.GetCertificate(cn)
		if err != nil {
			require.True(t, qrdbsdk.IsDAONotFound(err), "certificate %q: %v", cn, err)
			st.serials[cn] = ""
			continue
		}
		st.serials[cn] = cert.SerialNumber.String()
	}
	key, err := f.backend.GetKey(context.Background(), f.keyAttrs(t, partialRootCN))
	if err != nil {
		require.ErrorIs(t, err, backendpkg.ErrKeyNotFound)
		return st
	}
	signer, ok := key.(crypto.Signer)
	require.True(t, ok)
	st.rootPub, err = x509.MarshalPKIXPublicKey(signer.Public())
	require.NoError(t, err)
	return st
}

// partialCase is one partial state: remove takes it out of an initialized
// store, missing is the text the Load error names, keyMissing marks a state
// whose missing part is a key.
type partialCase struct {
	name       string
	remove     func(t *testing.T, f *partialFixture)
	missing    string
	keyMissing bool
}

func partialCases() []partialCase {
	return []partialCase{
		{
			name:       "root certificate without its key",
			remove:     func(t *testing.T, f *partialFixture) { f.deleteKey(t, partialRootCN) },
			missing:    "root key",
			keyMissing: true,
		},
		{
			name:    "root without the issuing intermediate",
			remove:  func(t *testing.T, f *partialFixture) { f.deleteCert(t, partialIssuingCN) },
			missing: partialIssuingCN,
		},
		{
			name:    "root and issuing intermediate without another configured intermediate",
			remove:  func(t *testing.T, f *partialFixture) { f.deleteCert(t, partialClusterCN) },
			missing: partialClusterCN,
		},
		{
			name:       "issuing intermediate key missing",
			remove:     func(t *testing.T, f *partialFixture) { f.deleteKey(t, partialIssuingCN) },
			missing:    partialIssuingCN,
			keyMissing: true,
		},
		{
			name:       "other intermediate key missing",
			remove:     func(t *testing.T, f *partialFixture) { f.deleteKey(t, partialClusterCN) },
			missing:    partialClusterCN,
			keyMissing: true,
		},
		{
			name:    "intermediate certificate present without the root",
			remove:  func(t *testing.T, f *partialFixture) { f.deleteCert(t, partialRootCN) },
			missing: partialRootCN,
		},
		{
			name: "intermediate certificate present without the root certificate or key",
			remove: func(t *testing.T, f *partialFixture) {
				f.deleteCert(t, partialRootCN)
				f.deleteKey(t, partialRootCN)
			},
			missing: partialRootCN,
		},
	}
}

func TestCA_Load_PartialState_ReturnsErrCAIncomplete(t *testing.T) {
	for _, tc := range partialCases() {
		t.Run(tc.name, func(t *testing.T) {
			f := newPartialFixture(t, true)
			tc.remove(t, f)

			loaded := f.instance()
			err := loaded.Load(context.Background())
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCAIncomplete)
			assert.NotErrorIs(t, err, ErrCertificateNotFound, partialStateNotes)
			assert.Contains(t, err.Error(), tc.missing)
			if tc.keyMissing {
				assert.ErrorIs(t, err, ErrKeyStoreRequired)
			}
			assert.False(t, loaded.IsInitialized())
		})
	}
}

func TestCA_Init_PartialState_RefusesAndKeepsRoot(t *testing.T) {
	cases := append(partialCases(), partialCase{
		name: "root key without any certificate",
		remove: func(t *testing.T, f *partialFixture) {
			for _, identity := range f.cfg.Identity {
				f.deleteCert(t, identity.Subject.CommonName)
			}
		},
	})
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newPartialFixture(t, true)
			tc.remove(t, f)
			before := f.state(t)

			initialized := f.instance()
			err := initialized.Init(context.Background())
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCAStateExists)
			assert.False(t, initialized.IsInitialized())

			after := f.state(t)
			assert.Equal(t, before.serials, after.serials, "Init must write no certificate over a partly stored CA")
			assert.Equal(t, before.rootPub, after.rootPub, "Init must not create or replace the root key")
		})
	}
}

// TestCA_Load_RootKeyWithoutCertificates: a root key stored with no
// certificate (an Init that failed after it wrote the key) is a partly
// stored CA, not an empty store: Load returns ErrCAIncomplete, never
// ErrCertificateNotFound, and Init refuses over it (go-xkms#3264).
func TestCA_Load_RootKeyWithoutCertificates(t *testing.T) {
	f := newPartialFixture(t, true)
	for _, identity := range f.cfg.Identity {
		f.deleteCert(t, identity.Subject.CommonName)
	}
	err := f.instance().Load(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCAIncomplete)
	assert.NotErrorIs(t, err, ErrCertificateNotFound, partialStateNotes)
	assert.Contains(t, err.Error(), "root key")

	err = f.instance().Init(context.Background())
	assert.ErrorIs(t, err, ErrCAStateExists)
	assert.Contains(t, err.Error(), "root key")
}

// TestCA_Load_PinnedRootKeyWithoutCertificates: under ca.expected-root-spki
// a root key with no certificate is the pinned root Init re-signs
// (go-xkms#3061), so Load still reports the empty-store sentinel and Init
// re-signs the same key.
func TestCA_Load_PinnedRootKeyWithoutCertificates(t *testing.T) {
	f := newPartialFixture(t, true)
	before := f.state(t)
	pub, err := x509.ParsePKIXPublicKey(before.rootPub)
	require.NoError(t, err)
	pin, err := RootSPKIPin(pub)
	require.NoError(t, err)
	for _, identity := range f.cfg.Identity {
		f.deleteCert(t, identity.Subject.CommonName)
	}
	f.cfg.ExpectedRootSPKI = pin

	err = f.instance().Load(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertificateNotFound)
	assert.NotErrorIs(t, err, ErrCAIncomplete)

	require.NoError(t, f.instance().Init(context.Background()))
	assert.Equal(t, before.rootPub, f.state(t).rootPub, "Init must re-sign the pinned root key")
}

// TestCA_Load_RootKeyLookupFailureIsNotEmpty: with no certificate stored, a
// root key lookup the backend cannot answer fails Load as
// ErrKeyRetrievalFailed carrying the backend's error, never as the
// empty-store sentinel a caller answers with Init.
func TestCA_Load_RootKeyLookupFailureIsNotEmpty(t *testing.T) {
	f := newPartialFixture(t, false)
	access := &keyAccessError{cn: partialRootCN}
	loaded := f.instance()
	failing := &cnFailingBackend{Backend: f.backend, cn: f.keyAttrs(t, partialRootCN).CN, err: access}
	loaded.keyStore = failing
	loaded.keystoreMap = map[types.StoreType]xkms.Backend{types.StoreSoftware: failing}

	err := loaded.Load(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyRetrievalFailed)
	assert.NotErrorIs(t, err, ErrCertificateNotFound)
	assert.NotErrorIs(t, err, ErrCAIncomplete)
	var got *keyAccessError
	require.ErrorAs(t, err, &got)
}

func TestCA_EmptyStore_LoadNotFoundThenInit(t *testing.T) {
	f := newPartialFixture(t, false)

	err := f.instance().Load(context.Background())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCertificateNotFound)
	assert.NotErrorIs(t, err, ErrCAIncomplete)

	initialized := f.instance()
	require.NoError(t, initialized.Init(context.Background()))
	root, err := initialized.CACertificate()
	require.NoError(t, err)
	require.NotNil(t, root)

	loaded := f.instance()
	require.NoError(t, loaded.Load(context.Background()))
	stored, err := f.cs.GetCertificate(partialRootCN)
	require.NoError(t, err)
	assert.Equal(t, initialized.rootCert.SerialNumber, stored.SerialNumber)
	assert.Equal(t, initialized.rootCert.SerialNumber, loaded.rootCert.SerialNumber)
}
