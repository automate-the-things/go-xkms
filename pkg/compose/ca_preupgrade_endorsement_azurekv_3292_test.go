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
	"crypto/x509"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const preUpgradeEndorsementCN = "endorsement.example"

// withPreUpgradeEndorsement adds a TPM endorsement intermediate below the
// root of params, its key in the same Azure Key Vault.
func withPreUpgradeEndorsement(params CAParams) CAParams {
	root := params.Config.Identity[0]
	keys := ca.DefaultKeyConfig()
	keys[0].KeyType = "CA"
	keys[0].StoreType = types.StoreAzureKV
	params.Config.Identity = append(params.Config.Identity, ca.Identity{
		Subject:           ca.Subject{CommonName: preUpgradeEndorsementCN, Organization: root.Subject.Organization, Country: "US"},
		Valid:             ca.DefaultIntermediateValidityYears,
		Keys:              keys,
		ParentCA:          root.Subject.CommonName,
		Purpose:           ca.IdentityPurposeTPMEndorsement,
		MaxPathLengthZero: true,
	})
	return params
}

func endorsementKeyAttrs() *types.KeyAttributes {
	return &types.KeyAttributes{CN: preUpgradeEndorsementCN, KeyType: types.KeyTypeCA, StoreType: types.StoreAzureKV, KeyAlgorithm: x509.ECDSA}
}

// TestBuildCA_PreUpgradeAzureEndorsement_LoadAdoptsStoredKey (#3411): a node
// whose TPM endorsement intermediate certificate is stored and whose key
// carries no owner (a release before owner tags) loads: Load adopts the key
// after the backend checked it holds the stored certificate's public key, as
// it does for every other configured CA key, and creates no key.
func TestBuildCA_PreUpgradeAzureEndorsement_LoadAdoptsStoredKey(t *testing.T) {
	ctx := context.Background()
	vault, pub := preUpgradeVault(t, preUpgradeRootCN)
	kty, curve := azkeys.KeyTypeEC, azkeys.CurveNameP256
	_, err := vault.CreateKey(ctx, preUpgradeEndorsementCN, azkeys.CreateKeyParameters{Kty: &kty, Curve: &curve}, nil)
	require.NoError(t, err)

	state, keyStorage := newPreUpgradeState(t), storage.New()
	params, cloud := preUpgradeCAParams(t, vault, state, keyStorage)
	params = withPreUpgradeEndorsement(params)
	pin, err := ca.RootSPKIPin(pub)
	require.NoError(t, err)
	params.Config.ExpectedRootSPKI = pin
	_, err = BuildCA(ctx, params)
	require.NoError(t, err, "Init adopts the configured root and endorsement keys")
	_, err = cloud.GetKey(ctx, endorsementKeyAttrs())
	require.NoError(t, err)

	// Back to the pre-upgrade state: both keys lose their owner tags.
	for _, cn := range []string{preUpgradeRootCN, preUpgradeEndorsementCN} {
		_, err = vault.UpdateKey(ctx, cn, "", azkeys.UpdateKeyParameters{Tags: map[string]*string{}}, nil)
		require.NoError(t, err)
	}
	params, cloud = preUpgradeCAParams(t, vault, state, keyStorage)
	params = withPreUpgradeEndorsement(params)
	_, err = cloud.GetKey(ctx, endorsementKeyAttrs())
	require.ErrorIs(t, err, backendpkg.ErrKeyNotAdopted)

	built, err := BuildCA(ctx, params)
	require.NoError(t, err, "Load adopts the stored endorsement intermediate's key")
	require.NotNil(t, built)
	_, err = cloud.GetKey(ctx, endorsementKeyAttrs())
	require.NoError(t, err, "the endorsement key carries our owner again")
	require.Equal(t, 1, vault.CreateKeyCallCount(preUpgradeEndorsementCN), "no key is created")
}
