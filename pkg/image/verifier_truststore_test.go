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

package image

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/daotestutil"
)

// The trust-roots store plugs into VerifierConfig as is, with no adapter.
var _ RootStore[truststore.CertPurpose] = (*truststore.FileStore)(nil)

// newTrustStore opens an empty file-backed trust-roots store.
func newTrustStore(t *testing.T) *truststore.FileStore {
	t.Helper()
	store, err := truststore.NewFileStore(&truststore.FileStoreConfig{BaseDir: t.TempDir()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	return store
}

// addRoot adds root to store under purpose.
func addRoot(t *testing.T, store *truststore.FileStore, root *x509.Certificate, purpose truststore.CertPurpose) {
	t.Helper()
	require.NoError(t, store.AddCertificateWithOptions(root, &truststore.AddCertificateOptions{Purpose: purpose}))
}

// storeVerifier builds a verifier that anchors on store's image-signer roots.
func storeVerifier(t *testing.T, f *signerFixture, store *truststore.FileStore) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(&VerifierConfig[truststore.CertPurpose]{
		Registry:    f.client,
		Roots:       store,
		Purpose:     truststore.PurposeImageSigner,
		Revocations: &testRevocations{},
	})
	require.NoError(t, err)
	return verifier
}

// TestVerifier_VerifyImage_PersistedTrustRootStore: the image verifier fed
// the persisted trust-root store (PurposeImageSigner) trusts the signer
// root installed there.
func TestVerifier_VerifyImage_PersistedTrustRootStore(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	f.pushAttestation(t, f.validAttestation(t))

	store, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.Add(t.Context(), f.pki.certificate,
		&truststore.AddCertificateOptions{Purpose: truststore.PurposeImageSigner}))

	verifier, err := NewVerifier(&VerifierConfig[truststore.CertPurpose]{
		Registry:    f.client,
		Roots:       store,
		Purpose:     truststore.PurposeImageSigner,
		Revocations: &testRevocations{},
	})
	require.NoError(t, err)

	result, err := verifier.VerifyImage(t.Context(), f.ref)
	require.NoError(t, err, "a signer root in the persisted store is trusted")
	assert.Equal(t, f.digest, result.Digest)
}

// TestVerifier_VerifyImage_PersistedTrustRootStoreOtherPurpose: a root the
// store files under another purpose does not sign images.
func TestVerifier_VerifyImage_PersistedTrustRootStoreOtherPurpose(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	f.pushAttestation(t, f.validAttestation(t))

	store, err := truststore.NewDAOStore(daotestutil.NewGuardedMemoryDAOFactory(t))
	require.NoError(t, err)
	t.Cleanup(func() { _ = store.Close() })
	require.NoError(t, store.Add(t.Context(), f.pki.certificate,
		&truststore.AddCertificateOptions{Purpose: truststore.PurposeUserCA}))

	verifier, err := NewVerifier(&VerifierConfig[truststore.CertPurpose]{
		Registry:    f.client,
		Roots:       store,
		Purpose:     truststore.PurposeImageSigner,
		Revocations: &testRevocations{},
	})
	require.NoError(t, err)

	_, err = verifier.VerifyImage(t.Context(), f.ref)
	require.Error(t, err)
}

func TestVerifier_TrustStore_ImageSignerRootVerifies(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	f.pushAttestation(t, f.validAttestation(t))
	store := newTrustStore(t)
	addRoot(t, store, f.pki.certificate, truststore.PurposeImageSigner)

	result, err := storeVerifier(t, f, store).VerifyImage(t.Context(), f.ref)
	require.NoError(t, err)
	assert.Equal(t, f.digest, result.Digest)
}

func TestVerifier_TrustStore_OtherPurposesDoNotAnchor(t *testing.T) {
	tests := map[string]truststore.CertPurpose{
		"general":          truststore.PurposeGeneral,
		"tpm manufacturer": truststore.PurposeTPMManufacturer,
		"synced":           truststore.PurposeSynced,
	}
	for name, purpose := range tests {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{})
			f.pushAttestation(t, f.validAttestation(t))
			store := newTrustStore(t)
			addRoot(t, store, f.pki.certificate, purpose)

			result, err := storeVerifier(t, f, store).VerifyImage(t.Context(), f.ref)
			require.ErrorIs(t, err, ErrNoTrustedRoots)
			assert.Nil(t, result)
		})
	}
}

func TestVerifier_TrustStore_ReclassifiedRootVerifiesOnNextCall(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	f.pushAttestation(t, f.validAttestation(t))
	store := newTrustStore(t)
	addRoot(t, store, f.pki.certificate, truststore.PurposeSynced)
	verifier := storeVerifier(t, f, store)

	result, err := verifier.VerifyImage(t.Context(), f.ref)
	require.ErrorIs(t, err, ErrNoTrustedRoots, "a synced root is quarantined")
	assert.Nil(t, result)

	require.NoError(t, store.SetPurpose(truststore.Fingerprint(f.pki.certificate), truststore.PurposeImageSigner))

	result, err = verifier.VerifyImage(t.Context(), f.ref)
	require.NoError(t, err, "roots are read on every call")
	assert.Equal(t, f.digest, result.Digest)
}

func TestVerifier_TrustStore_RemovedRootNoLongerVerifies(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	f.pushAttestation(t, f.validAttestation(t))
	store := newTrustStore(t)
	addRoot(t, store, f.pki.certificate, truststore.PurposeImageSigner)
	verifier := storeVerifier(t, f, store)

	_, err := verifier.VerifyImage(t.Context(), f.ref)
	require.NoError(t, err)

	require.NoError(t, store.RemoveCertificate(truststore.Fingerprint(f.pki.certificate)))

	result, err := verifier.VerifyImage(t.Context(), f.ref)
	require.ErrorIs(t, err, ErrNoTrustedRoots)
	assert.Nil(t, result)
}
