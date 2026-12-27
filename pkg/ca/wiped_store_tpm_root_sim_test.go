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

//go:build tpm_simulator

package ca

import (
	"context"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	tpmbackend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tpmblobtest"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// tpmRootDeployment is one deployment whose root key lives in a TPM: the TPM
// outlives a wipe, the key blobs and the certificates in the data directory
// do not.
type tpmRootDeployment struct {
	backend xkms.Backend
	blobs   *store.BlobStore
	stores  *pinnedRootStores
}

func newTPMRootDeployment(t *testing.T) *tpmRootDeployment {
	t.Helper()
	blobs := tpmblobtest.New(t)
	tpmBackend, err := tpmbackend.NewBackend(&tpmbackend.Config{
		UseSimulator: true,
		Keys:         blobs,
		CN:           "ca-continuity-tpm",
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, tpmBackend.Close()) })
	backend, err := xkms.New(&xkms.BackendConfig{Backend: tpmBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	return &tpmRootDeployment{backend: backend, blobs: blobs, stores: newPinnedRootStores(t)}
}

// wipe deletes the root key's blobs and every certificate record.
func (d *tpmRootDeployment) wipe(t *testing.T, cn string) {
	t.Helper()
	require.NoError(t, d.blobs.Delete(&types.KeyAttributes{CN: cn}))
	_, err := d.blobs.Get(&types.KeyAttributes{CN: cn}, store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, err, store.ErrBlobNotFound)
	d.stores.wipeCertificates(t)
}

// rootCA builds the root-only CA of the deployment, its key in the TPM and,
// when handle is not zero, kept at that persistent handle.
func (d *tpmRootDeployment) rootCA(t *testing.T, cn string, handle uint32, pin string) *CA {
	t.Helper()
	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = cn
	key := keyConfig(types.AlgorithmECDSA, types.StoreTPM2)
	key.TPMPersistentHandle = handle
	config.Identity[0].Keys = []*types.KeyConfig{key}
	config.ExpectedRootSPKI = pin

	caIface, err := NewFromMultiIdentityConfig(&MultiIdentityParams{
		Config:           config,
		KeyStore:         d.backend,
		BackendForStore:  singleBackendFactory(d.backend),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        d.stores.certs,
	})
	require.NoError(t, err)
	concrete, ok := caIface.(*CA)
	require.True(t, ok)
	return concrete
}

// TestInit_WipedStoreKeepsTPMRoot: a root key kept at a persistent TPM handle
// survives a wipe of its blobs and of every certificate. The re-created CA
// signs the same public key, and a client that kept the old root certificate
// trusts a certificate the new CA issues.
func TestInit_WipedStoreKeepsTPMRoot(t *testing.T) {
	ctx := context.Background()

	t.Run("persistent handle keeps the root", func(t *testing.T) {
		const cn = "TPM Persistent Root CA"
		d := newTPMRootDeployment(t)
		first := d.rootCA(t, cn, 0x81000120, "")
		require.NoError(t, first.Init(ctx))
		oldRoot, err := first.CACertificate()
		require.NoError(t, err)
		pin, err := RootSPKIPin(oldRoot.PublicKey)
		require.NoError(t, err)

		d.wipe(t, cn)

		again := d.rootCA(t, cn, 0x81000120, pin)
		require.NoError(t, again.Init(ctx), "the pinned root must be found at its handle")
		newRoot, err := again.CACertificate()
		require.NoError(t, err)
		assert.Equal(t, oldRoot.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo)

		issued, err := again.IssueCertificate(ctx, &CertificateRequest{
			TenantID: testTenant,
			Subject:  Subject{CommonName: "leaf.after-wipe.example.com"},
			Valid:    1,
		})
		require.NoError(t, err)
		oldTrust := x509.NewCertPool()
		oldTrust.AddCert(oldRoot)
		_, err = issued.Certificate.Verify(x509.VerifyOptions{
			Roots:     oldTrust,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		})
		require.NoError(t, err, "a client holding the old root must trust the new CA")
	})

	t.Run("without a handle the wipe loses the root", func(t *testing.T) {
		const cn = "TPM Blob Root CA"
		d := newTPMRootDeployment(t)
		first := d.rootCA(t, cn, 0, "")
		require.NoError(t, first.Init(ctx))
		oldRoot, err := first.CACertificate()
		require.NoError(t, err)
		pin, err := RootSPKIPin(oldRoot.PublicKey)
		require.NoError(t, err)

		d.wipe(t, cn)

		again := d.rootCA(t, cn, 0, pin)
		requireRootMismatch(t, again.Init(ctx), pin)
	})
}
