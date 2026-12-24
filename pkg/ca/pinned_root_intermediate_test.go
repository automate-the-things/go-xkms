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

	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// pinnedHierarchyConfig is a root with one issuing intermediate, the
// intermediate selected, so NewFromMultiIdentityConfig would flatten it.
func pinnedHierarchyConfig(pin string) *MultiIdentityCAConfig {
	config := DefaultMultiIdentityCAConfig()
	config.Identity[0].Subject.CommonName = "Pinned Root CA"
	intermediate := DefaultMultiIdentityCAConfigWithIntermediate().Identity[1]
	intermediate.Subject.CommonName = "Pinned Issuing CA"
	config.Identity = append(config.Identity, intermediate)
	config.SelectedCA = 1
	config.ExpectedRootSPKI = pin
	return config
}

func newPinnedHierarchyParams(t *testing.T, s *pinnedRootStores, pin string) *MultiIdentityParams {
	t.Helper()
	swBackend, err := software.NewBackend(&software.Config{KeyStorage: s.keys})
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: swBackend, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	return &MultiIdentityParams{
		Config:           pinnedHierarchyConfig(pin),
		KeyStore:         backend,
		BackendForStore:  singleBackendFactory(backend),
		RevocationStore:  storage.NewMemory(),
		UnloggedIssuance: true,
		CertStore:        s.certs,
	}
}

// The pin names the root key even when an intermediate is the selected
// issuer: NewFromMultiIdentityConfig must compare it against the root, never
// against the intermediate it would otherwise flatten to.
func TestNewFromMultiIdentityConfig_PinChecksRootNotIntermediate(t *testing.T) {
	stores := newPinnedRootStores(t)
	firstIface, err := NewHierarchicalCA(newPinnedHierarchyParams(t, stores, ""))
	require.NoError(t, err)
	first, ok := firstIface.(*CA)
	require.True(t, ok)
	require.NoError(t, first.Init(context.Background()))
	root, err := stores.certs.GetCertificate("Pinned Root CA")
	require.NoError(t, err)
	issuing, err := stores.certs.GetCertificate("Pinned Issuing CA")
	require.NoError(t, err)
	rootPin, err := RootSPKIPin(root.PublicKey)
	require.NoError(t, err)
	issuingPin, err := RootSPKIPin(issuing.PublicKey)
	require.NoError(t, err)
	require.NotEqual(t, rootPin, issuingPin)

	// Pinned to the intermediate's key: refused, the root key is not it.
	stores.wipeCertificates(t)
	keysBefore := stores.keyNames(t)
	refusedIface, err := NewFromMultiIdentityConfig(newPinnedHierarchyParams(t, stores, issuingPin))
	require.NoError(t, err)
	err = refusedIface.Init(context.Background())
	mismatch := requireRootMismatch(t, err, issuingPin)
	assert.Equal(t, rootPin, mismatch.Actual)
	assert.Equal(t, "Pinned Root CA", mismatch.CN)
	assert.ElementsMatch(t, keysBefore, stores.keyNames(t), "the key store must be unchanged")

	// Pinned to the root's key: accepted, the same root key is re-signed.
	acceptedIface, err := NewFromMultiIdentityConfig(newPinnedHierarchyParams(t, stores, rootPin))
	require.NoError(t, err)
	require.NoError(t, acceptedIface.Init(context.Background()))
	newRoot, err := stores.certs.GetCertificate("Pinned Root CA")
	require.NoError(t, err)
	assert.Equal(t, root.RawSubjectPublicKeyInfo, newRoot.RawSubjectPublicKeyInfo)
	assert.ElementsMatch(t, keysBefore, stores.keyNames(t), "no key is generated")
}
