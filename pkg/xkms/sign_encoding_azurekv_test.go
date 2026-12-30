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

package xkms

import (
	"context"
	"encoding/asn1"
	"math/big"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/azurekv"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	SignEncodingCases = append(SignEncodingCases, SignEncodingCase{
		Backend: "azurekv",
		Provider: func(t *testing.T) types.KeyProvider {
			b, err := azurekv.NewBackendWithClient(&azurekv.Config{
				VaultURL:    "https://test-vault.vault.azure.net/",
				KeyStorage:  storage.New(),
				CertStorage: storage.New(),
			}, rawKeyVault{azurekv.NewMockKeyVaultClient()})
			require.NoError(t, err)
			return b
		},
	})
}

// rawKeyVault answers an ECDSA sign with the raw r || s, as Key Vault does
// (RFC 7518 section 3.4); the package's mock answers in DER.
type rawKeyVault struct {
	*azurekv.MockKeyVaultClient
}

func (c rawKeyVault) Sign(ctx context.Context, name, version string, params azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error) {
	resp, err := c.MockKeyVaultClient.Sign(ctx, name, version, params, options)
	if err != nil {
		return resp, err
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(resp.Result, &sig); err != nil {
		return resp, err
	}
	resp.Result = make([]byte, 64)
	sig.R.FillBytes(resp.Result[:32])
	sig.S.FillBytes(resp.Result[32:])
	return resp, nil
}
