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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto/x509"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

const reviewKeyRing = "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/"

// TestAdoptKey_ChecksTheSelectedVersion: adoption checks the version every
// use selects, not the template of future versions: an RSA decryption key
// whose version is of another size, and a symmetric key whose primary is
// disabled, are refused and get no owner label; a decryption key whose
// template differs but whose version fits is adopted (go-xkms#3292).
func TestAdoptKey_ChecksTheSelectedVersion(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()

	plant := func(cn string, purpose kmspb.CryptoKey_CryptoKeyPurpose, template, version kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, state kmspb.CryptoKeyVersion_CryptoKeyVersionState, primary bool) {
		key := &kmspb.CryptoKey{
			Name:            reviewKeyRing + cn,
			Purpose:         purpose,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: template},
		}
		v := &kmspb.CryptoKeyVersion{Name: key.Name + "/cryptoKeyVersions/1", State: state, Algorithm: version}
		if primary {
			key.Primary = &kmspb.CryptoKeyVersion{Name: v.Name, State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: version}
		}
		client.PutCryptoKey(key)
		client.versions[key.Name] = []*kmspb.CryptoKeyVersion{v}
	}
	plant("wrap-wrong-size", kmspb.CryptoKey_ASYMMETRIC_DECRYPT,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256, kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA256,
		kmspb.CryptoKeyVersion_ENABLED, false)
	plant("wrap-new-template", kmspb.CryptoKey_ASYMMETRIC_DECRYPT,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA256, kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256,
		kmspb.CryptoKeyVersion_ENABLED, false)
	plant("seal-disabled", kmspb.CryptoKey_ENCRYPT_DECRYPT,
		kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION, kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION,
		kmspb.CryptoKeyVersion_DISABLED, true)
	b := newAdoptBackend(t, client)

	wrap := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{CN: cn, KeyType: types.KeyTypeEncryption, StoreType: backend.STORE_GCPKMS, KeyAlgorithm: x509.RSA}
	}
	seal := &types.KeyAttributes{CN: "seal-disabled", KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM}

	require.ErrorIs(t, b.AdoptKey(ctx, wrap("wrap-wrong-size"), nil), ErrAdoptedKeyMismatch, "a 4096-bit version is not a 2048-bit key")
	require.ErrorIs(t, b.AdoptKey(ctx, seal, nil), ErrAdoptedKeyMismatch, "a disabled primary cannot seal")
	for _, cn := range []string{"wrap-wrong-size", "seal-disabled"} {
		require.False(t, hasOurLabel(client.keys[reviewKeyRing+cn].Labels), "a refused key %s gets no owner label", cn)
	}
	require.NoError(t, b.AdoptKey(ctx, wrap("wrap-new-template"), nil), "the version in use is a 2048-bit decryption version")
}

// TestGenerateSymmetricKey_LabelsAreValid: a symmetric key is created with
// label values Cloud KMS accepts, the owner's among them, so a first seal
// key is created at all (go-xkms#3292).
func TestGenerateSymmetricKey_LabelsAreValid(t *testing.T) {
	client := newAdoptKMS()
	b := newAdoptBackend(t, client)
	attrs := &types.KeyAttributes{CN: "seal-new", TenantID: "tenant-a", KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM}

	_, err := b.GenerateSymmetricKey(context.Background(), attrs)
	require.NoError(t, err)
	require.Equal(t, map[string]string{
		"created-by":    "go-xkms",
		"key-type":      "encryption",
		"key-algorithm": "aes256-gcm",
		ownerLabel:      ownerHash("tenant-a"),
		managedLabel:    managedLabelValue,
	}, client.keys[reviewKeyRing+attrs.CN].Labels)
}

// TestAdoptKey_FinishesAnInterruptedAdoption: a key whose labels already
// name the caller as owner but which has no record is an adoption that
// stopped before its record was written. The owner finishes it; another
// tenant is refused, and a finished adoption is not repeated (go-xkms#3292).
func TestAdoptKey_FinishesAnInterruptedAdoption(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	key := &kmspb.CryptoKey{
		Name:            reviewKeyRing + "half-adopted",
		Purpose:         kmspb.CryptoKey_ENCRYPT_DECRYPT,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION},
		Labels:          ownerLabels(nil, "tenant-a"),
	}
	v := &kmspb.CryptoKeyVersion{Name: key.Name + "/cryptoKeyVersions/1", State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION}
	key.Primary = v
	client.PutCryptoKey(key)
	client.versions[key.Name] = []*kmspb.CryptoKeyVersion{v}
	b := newAdoptBackend(t, client)

	seal := func(tenant string) *types.KeyAttributes {
		return &types.KeyAttributes{CN: "half-adopted", TenantID: tenant, KeyType: backend.KEY_TYPE_ENCRYPTION, StoreType: backend.STORE_GCPKMS, SymmetricAlgorithm: types.SymmetricAES256GCM}
	}
	require.ErrorIs(t, b.AdoptKey(ctx, seal("tenant-b"), nil), ErrKeyTenantMismatch, "another tenant cannot finish the adoption")
	require.NoError(t, b.AdoptKey(ctx, seal("tenant-a"), nil), "the owner finishes the adoption")
	record, found, err := b.readKeyRecord(ctx, "half-adopted")
	require.NoError(t, err)
	require.True(t, found, "the finished adoption writes the record")
	require.Equal(t, "tenant-a", record[tenantIDField])
	require.ErrorIs(t, b.AdoptKey(ctx, seal("tenant-a"), nil), ErrKeyTenantMismatch, "a finished adoption is already owned")
}
