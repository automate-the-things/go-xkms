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
	"crypto/elliptic"
	"crypto/x509"
	"math/big"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyUsedByLiveCertificate_CNAddressedBackend: the GCP KMS backend
// addresses a key by its common name within its key ring, so two records
// that differ only in partition and key type name one remote key. The
// unrevoked certificate of the other record keeps that key.
func TestKeyUsedByLiveCertificate_CNAddressedBackend(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	attrs := func(partition types.Partition, keyType types.KeyType) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            "kms-shared.example.com",
			Partition:     partition,
			StoreType:     types.StoreGCPKMS,
			KeyType:       keyType,
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}
	}
	revoked, other := big.NewInt(0x5101), big.NewInt(0x5102)
	require.NoError(t, ca.recordIssuedKey(ctx, revoked, attrs("tenant-a", types.KeyTypeTLS)))
	require.NoError(t, ca.recordIssuedKey(ctx, other, attrs("tenant-b", types.KeyTypeSigning)))

	used, err := ca.keyUsedByLiveCertificate(ctx, attrs("tenant-a", types.KeyTypeTLS), &x509.Certificate{SerialNumber: revoked})
	require.NoError(t, err)
	require.True(t, used, "the other certificate uses the same remote key")
}


// TestKeyUsedByLiveCertificate_AWSKeyOfAnotherTenant: AWS KMS addresses a
// key by its tenant and common name, so a record of another tenant with the
// same common name names another key, and its certificate is no user of the
// revoked certificate's key.
func TestKeyUsedByLiveCertificate_AWSKeyOfAnotherTenant(t *testing.T) {
	ca := setupTestCA(t)
	ctx := context.Background()
	attrs := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:            "aws-shared-cn",
			TenantID:      tenant,
			StoreType:     types.StoreAWSKMS,
			KeyType:       types.KeyTypeTLS,
			KeyAlgorithm:  x509.ECDSA,
			ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
		}
	}
	revoked, other := big.NewInt(0x5201), big.NewInt(0x5202)
	require.NoError(t, ca.recordIssuedKey(ctx, revoked, attrs("tenant-a")))
	require.NoError(t, ca.recordIssuedKey(ctx, other, attrs("tenant-b")))

	used, err := ca.keyUsedByLiveCertificate(ctx, attrs("tenant-a"), &x509.Certificate{SerialNumber: revoked})
	require.NoError(t, err)
	require.False(t, used, "another tenant's certificate uses another key")

	sameTenant := big.NewInt(0x5203)
	require.NoError(t, ca.recordIssuedKey(ctx, sameTenant, attrs("tenant-a")))
	used, err = ca.keyUsedByLiveCertificate(ctx, attrs("tenant-a"), &x509.Certificate{SerialNumber: revoked})
	require.NoError(t, err)
	require.True(t, used, "a certificate of the same tenant's key is a user")
}
