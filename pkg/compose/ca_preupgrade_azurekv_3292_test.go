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

//go:build azurekv

package compose

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

const preUpgradeRootCN = "root.example"

// preUpgradeVault returns a mock vault holding an ECDSA P-256 key under the
// bare name cn with no tags, as a key made before keys carried their owner,
// and the key's public key.
func preUpgradeVault(t *testing.T, cn string) (*azurekv.MockKeyVaultClient, crypto.PublicKey) {
	t.Helper()
	ctx := context.Background()
	vault := azurekv.NewMockKeyVaultClient()
	kty, curve := azkeys.KeyTypeEC, azkeys.CurveNameP256
	_, err := vault.CreateKey(ctx, cn, azkeys.CreateKeyParameters{Kty: &kty, Curve: &curve}, nil)
	require.NoError(t, err)
	pemBytes, err := vault.GetPublicKey(ctx, cn, "")
	require.NoError(t, err)
	block, _ := pem.Decode(pemBytes)
	require.NotNil(t, block)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	require.NoError(t, err)
	return vault, pub
}

// preUpgradeCAParams returns BuildCA parameters whose root key is in vault,
// with daos as the certificate store and keyStorage as the backend's record
// store, so a test can build twice over the same state.
func preUpgradeCAParams(t *testing.T, vault *azurekv.MockKeyVaultClient, state CAParams, keyStorage storage.Backend) (CAParams, xkms.Backend) {
	t.Helper()
	raw, err := azurekv.NewBackendWithClients(&azurekv.Config{
		VaultURL:    "https://mock-vault.vault.azure.net",
		KeyStorage:  keyStorage,
		CertStorage: storage.New(),
	}, vault, azurekv.NewMockSecretsClient())
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	cloud, err := xkms.New(&xkms.BackendConfig{Backend: raw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)

	cfg := ca.DefaultMultiIdentityCAConfig()
	cfg.Identity[0].Subject.CommonName = preUpgradeRootCN
	cfg.Identity[0].Keys[0].StoreType = types.StoreAzureKV
	state.Config = cfg
	state.BackendForStore = func(string, types.StoreType) (xkms.Backend, error) { return cloud, nil }
	state.UnloggedIssuance = true
	return state, cloud
}

func newPreUpgradeState(t *testing.T) CAParams {
	t.Helper()
	return CAParams{DAOs: testutil.NewMemoryDAOFactory(), Storage: memoryStorage(t)}
}

func rootKeyAttrs() *types.KeyAttributes {
	return &types.KeyAttributes{CN: preUpgradeRootCN, KeyType: types.KeyTypeCA, StoreType: types.StoreAzureKV, KeyAlgorithm: x509.ECDSA}
}

// buildPinnedRoot runs BuildCA over an empty certificate store and a
// pre-upgrade root key under ca.expected-root-spki: Init adopts the
// configured key and re-signs it.
func buildPinnedRoot(t *testing.T, state CAParams, vault *azurekv.MockKeyVaultClient, keyStorage storage.Backend, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	params, cloud := preUpgradeCAParams(t, vault, state, keyStorage)
	pin, err := ca.RootSPKIPin(pub)
	require.NoError(t, err)
	params.Config.ExpectedRootSPKI = pin

	_, err = cloud.GetKey(context.Background(), rootKeyAttrs())
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "the root key exists without our owner")

	_, err = BuildCA(context.Background(), params)
	require.NoError(t, err, "Init adopts the pinned root key the configuration names")

	certs, err := certstore.New(&certstore.Config{DAOs: state.DAOs})
	require.NoError(t, err)
	root, err := certs.GetCertificate(preUpgradeRootCN)
	require.NoError(t, err)
	require.True(t, pub.(interface{ Equal(crypto.PublicKey) bool }).Equal(root.PublicKey), "the root certificate certifies the existing key")
	_, err = cloud.GetKey(context.Background(), rootKeyAttrs())
	require.NoError(t, err, "the root key now carries our owner")
	require.Equal(t, 1, vault.CreateKeyCallCount(preUpgradeRootCN), "no key is created")
	return root
}

// TestBuildCA_PreUpgradeAzureRoot_InitAdoptsPinnedKey (go-xkms#3292): with
// an empty certificate store and a root key made before keys carried their
// owner, BuildCA under the root pin adopts the configured key and never
// creates another.
func TestBuildCA_PreUpgradeAzureRoot_InitAdoptsPinnedKey(t *testing.T) {
	vault, pub := preUpgradeVault(t, preUpgradeRootCN)
	buildPinnedRoot(t, newPreUpgradeState(t), vault, storage.New(), pub)
}

// TestBuildCA_PreUpgradeAzureRoot_InitPinMismatchRefused (go-xkms#3292): a
// pre-upgrade root key that is not the pinned one stops BuildCA with a
// RootMismatchError and no certificate is written.
func TestBuildCA_PreUpgradeAzureRoot_InitPinMismatchRefused(t *testing.T) {
	vault, _ := preUpgradeVault(t, preUpgradeRootCN)
	_, otherPub := preUpgradeVault(t, "other.example")
	state := newPreUpgradeState(t)
	params, cloud := preUpgradeCAParams(t, vault, state, storage.New())
	pin, err := ca.RootSPKIPin(otherPub)
	require.NoError(t, err)
	params.Config.ExpectedRootSPKI = pin

	_, err = BuildCA(context.Background(), params)
	var mismatch *ca.RootMismatchError
	require.ErrorAs(t, err, &mismatch)
	_, err = cloud.GetKey(context.Background(), rootKeyAttrs())
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "a key refused by the pin keeps no owner (#3409)")

	certs, err := certstore.New(&certstore.Config{DAOs: state.DAOs})
	require.NoError(t, err)
	_, err = certs.GetCertificate(preUpgradeRootCN)
	assert.Error(t, err, "no root certificate is written")
	require.Equal(t, 1, vault.CreateKeyCallCount(preUpgradeRootCN), "no key is created")
}

// TestBuildCA_PreUpgradeAzureRoot_InitWithoutPinIsStoredState (go-xkms#3292):
// without a pin a pre-upgrade root key with no certificate is stored state:
// Load reports a partly stored CA (go-xkms#3264), so BuildCA stops with
// ErrCAIncomplete, never ErrKeyRetrievalFailed, and creates nothing.
func TestBuildCA_PreUpgradeAzureRoot_InitWithoutPinIsStoredState(t *testing.T) {
	vault, _ := preUpgradeVault(t, preUpgradeRootCN)
	params, _ := preUpgradeCAParams(t, vault, newPreUpgradeState(t), storage.New())

	_, err := BuildCA(context.Background(), params)
	require.ErrorIs(t, err, ca.ErrCAIncomplete)
	require.NotErrorIs(t, err, ca.ErrKeyRetrievalFailed)
	require.Equal(t, 1, vault.CreateKeyCallCount(preUpgradeRootCN), "no key is created")
}

// TestBuildCA_PreUpgradeAzureRoot_LoadAdoptsStoredKey (go-xkms#3292): a node
// whose root certificate is stored and whose root key carries no owner (a
// release before owner tags) loads through BuildCA: Load adopts the key the
// configuration names after checking it holds the certificate's public key,
// and the stored root is kept.
func TestBuildCA_PreUpgradeAzureRoot_LoadAdoptsStoredKey(t *testing.T) {
	vault, pub := preUpgradeVault(t, preUpgradeRootCN)
	state, keyStorage := newPreUpgradeState(t), storage.New()
	root := buildPinnedRoot(t, state, vault, keyStorage, pub)

	// Back to the pre-upgrade state: the key loses its owner tags.
	_, err := vault.UpdateKey(context.Background(), preUpgradeRootCN, "", azkeys.UpdateKeyParameters{Tags: map[string]*string{}}, nil)
	require.NoError(t, err)

	params, cloud := preUpgradeCAParams(t, vault, state, keyStorage)
	_, err = cloud.GetKey(context.Background(), rootKeyAttrs())
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted)

	built, err := BuildCA(context.Background(), params)
	require.NoError(t, err, "Load adopts the configured root key")
	require.NotNil(t, built)
	_, err = cloud.GetKey(context.Background(), rootKeyAttrs())
	require.NoError(t, err, "the root key carries our owner again")

	certs, err := certstore.New(&certstore.Config{DAOs: state.DAOs})
	require.NoError(t, err)
	after, err := certs.GetCertificate(preUpgradeRootCN)
	require.NoError(t, err)
	assert.Equal(t, root.Raw, after.Raw, "the stored root is kept")
	require.Equal(t, 1, vault.CreateKeyCallCount(preUpgradeRootCN), "no key is created")
}

// TestBuildCA_PreUpgradeAzureRoot_LoadMismatchRefused (go-xkms#3292): a
// stored root certificate whose configured key name holds another key stops
// BuildCA with ErrKeyCertMismatch, on the first start-up and every one after
// it; the stored root is kept and no key is created.
func TestBuildCA_PreUpgradeAzureRoot_LoadMismatchRefused(t *testing.T) {
	vault, pub := preUpgradeVault(t, preUpgradeRootCN)
	state := newPreUpgradeState(t)
	root := buildPinnedRoot(t, state, vault, storage.New(), pub)

	// Another vault holds another pre-upgrade key under the root's name.
	other, _ := preUpgradeVault(t, preUpgradeRootCN)
	keyStorage := storage.New()
	params, _ := preUpgradeCAParams(t, other, state, keyStorage)

	built, err := BuildCA(context.Background(), params)
	require.ErrorIs(t, err, ca.ErrKeyCertMismatch)
	assert.NotErrorIs(t, err, ca.ErrCertificateNotFound)
	assert.Nil(t, built)

	// The key was compared with the stored root before any owner write: it
	// keeps no owner, so its rightful tenant can still adopt it (#3409,
	// #3411), and the next start-up refuses it again.
	params, cloud := preUpgradeCAParams(t, other, state, keyStorage)
	_, err = cloud.GetKey(context.Background(), rootKeyAttrs())
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted, "a refused key keeps no owner")
	built, err = BuildCA(context.Background(), params)
	require.ErrorIs(t, err, ca.ErrKeyCertMismatch, "every start-up compares the key with the stored root")
	assert.Nil(t, built)

	certs, err := certstore.New(&certstore.Config{DAOs: state.DAOs})
	require.NoError(t, err)
	after, err := certs.GetCertificate(preUpgradeRootCN)
	require.NoError(t, err)
	assert.Equal(t, root.Raw, after.Raw, "the stored root is kept")
	require.Equal(t, 1, other.CreateKeyCallCount(preUpgradeRootCN), "no key is created")
}
