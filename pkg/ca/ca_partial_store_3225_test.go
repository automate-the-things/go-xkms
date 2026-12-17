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
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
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
// which then created the root again over the stored material. Load now
// reports ErrCAIncomplete for a partial store, and Init refuses with
// ErrCAExists when any configured certificate or the root key is stored.

const (
	partialRootCN     = "Test Root CA"
	partialIssuingCN  = "Test Platform CA"
	partialClusterCN  = "Test Cluster CA"
	partialStoreLabel = "go-xkms#3225"
)

// newPartialStoreCA builds an uninitialized hierarchical CA (root, issuing
// platform intermediate and a sibling cluster intermediate) over the given
// durable backend and certificate store, the way a restart builds one.
func newPartialStoreCA(t *testing.T, backend xkms.Backend, cs certstore.CertStore) *CA {
	t.Helper()
	got, err := NewHierarchicalCA(&MultiIdentityParams{
		Config:          clusterTestConfig(),
		KeyStore:        backend,
		BackendForStore: singleBackendFactory(backend),
		RevocationStore: storage.NewMemory(),
		CertStore:       cs,
	})
	require.NoError(t, err)
	concrete, ok := got.(*CA)
	require.True(t, ok)
	return concrete
}

// deleteCAKey removes the stored key of the configured identity cn.
func deleteCAKey(t *testing.T, c *CA, backend xkms.Backend, cn string) {
	t.Helper()
	ctx := context.Background()
	for i := range c.config.Identity {
		id := &c.config.Identity[i]
		if id.Subject.CommonName != cn {
			continue
		}
		attrs, err := c.getCAKeyAttributes(ctx, id)
		require.NoError(t, err)
		require.NoError(t, backend.DeleteKey(ctx, attrs))
		return
	}
	t.Fatalf("no configured identity %q", cn)
}

func TestCA_PartialStore_LoadAndInit_3225(t *testing.T) {
	tests := []struct {
		name string
		// damage removes part of a fully initialized CA from the stores.
		damage func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore)
		// wantLoad is the sentinel Load must report for the damaged store.
		wantLoad error
	}{
		{
			name: "root certificate without its key",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				deleteCAKey(t, c, backend, partialRootCN)
			},
			wantLoad: ErrKeyStoreRequired,
		},
		{
			name: "root key without any certificate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				for _, cn := range []string{partialRootCN, partialIssuingCN, partialClusterCN} {
					require.NoError(t, cs.DeleteCertificate(cn))
				}
			},
			wantLoad: ErrCAIncomplete,
		},
		{
			name: "intermediates without the root certificate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				require.NoError(t, cs.DeleteCertificate(partialRootCN))
				deleteCAKey(t, c, backend, partialRootCN)
			},
			wantLoad: ErrCAIncomplete,
		},
		{
			name: "root without the issuing intermediate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				require.NoError(t, cs.DeleteCertificate(partialIssuingCN))
			},
			wantLoad: ErrCAIncomplete,
		},
		{
			name: "root and issuing intermediate without another configured intermediate",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				require.NoError(t, cs.DeleteCertificate(partialClusterCN))
			},
			wantLoad: ErrCAIncomplete,
		},
		{
			name: "an intermediate key missing",
			damage: func(t *testing.T, c *CA, backend xkms.Backend, cs certstore.CertStore) {
				deleteCAKey(t, c, backend, partialClusterCN)
			},
			wantLoad: ErrKeyStoreRequired,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ctx := context.Background()
			backend, cs := newB9Backend(t)

			first := newPartialStoreCA(t, backend, cs)
			require.NoError(t, first.Init(ctx))
			firstRoot, err := cs.GetCertificate(partialRootCN)
			require.NoError(t, err)

			tc.damage(t, first, backend, cs)

			restarted := newPartialStoreCA(t, backend, cs)
			err = restarted.Load(ctx)
			require.Error(t, err)
			assert.ErrorIs(t, err, tc.wantLoad, "%s: Load must name the partial state", partialStoreLabel)
			assert.NotErrorIs(t, err, ErrCertificateNotFound,
				"%s: a CA stored in part must not read as an empty store", partialStoreLabel)

			err = restarted.Init(ctx)
			require.Error(t, err)
			assert.ErrorIs(t, err, ErrCAExists, "%s: Init must refuse over stored CA material", partialStoreLabel)
			assert.False(t, restarted.IsInitialized())

			// Init wrote nothing: a stored root certificate is the one it
			// found, and an absent one stays absent.
			root, err := cs.GetCertificate(partialRootCN)
			if err == nil {
				assert.Equal(t, firstRoot.Raw, root.Raw, "Init must not replace the stored root certificate")
			} else {
				assert.True(t, qrdbsdk.IsDAONotFound(err), "Init must not store a new root certificate, got %v", err)
			}
		})
	}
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
// instance over a fully stored CA refuses rather than minting a new root.
func TestCA_Init_RefusesOverCompleteStore_3225(t *testing.T) {
	ctx := context.Background()
	backend, cs := newB9Backend(t)

	require.NoError(t, newPartialStoreCA(t, backend, cs).Init(ctx))
	before, err := cs.GetCertificate(partialRootCN)
	require.NoError(t, err)

	err = newPartialStoreCA(t, backend, cs).Init(ctx)
	require.ErrorIs(t, err, ErrCAExists)

	after, err := cs.GetCertificate(partialRootCN)
	require.NoError(t, err)
	assert.Equal(t, before.Raw, after.Raw)
}
