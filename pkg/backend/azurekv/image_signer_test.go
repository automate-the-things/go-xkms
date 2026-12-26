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

package azurekv_test

import (
	"context"
	"crypto/elliptic"
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_IsAnImageKMSSigner proves the crypto.Signer the Azure Key Vault
// backend returns names the Azure Key Vault store, so pkg/image signs with it
// as it is: the image signer's KMS check accepts it and stops only at the
// next missing field, never at image.ErrSoftwareKey.
func TestSigner_IsAnImageKMSSigner(t *testing.T) {
	b, err := azurekv.NewBackendWithClients(&azurekv.Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, azurekv.NewMockKeyVaultClient(), azurekv.NewMockSecretsClient())
	require.NoError(t, err)

	attrs := &types.KeyAttributes{
		CN:            "image-signer",
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AZUREKV,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	}
	_, err = b.CreateKey(attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)

	held, ok := signer.(image.KMSSigner)
	require.True(t, ok, "%T names the store that holds its key", signer)
	require.Equal(t, types.StoreAzureKV, held.KMSKey().Store())
	_, err = image.NewSigner(&image.SignerConfig{Signer: signer})
	require.ErrorIs(t, err, image.ErrCertificateRequired, "an Azure Key Vault key passes the image signer's KMS check")
}
