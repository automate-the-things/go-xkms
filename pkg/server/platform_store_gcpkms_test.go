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

//go:build gcpkms

package server

import (
	"context"
	"errors"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestInitializePlatformStore_GCPKMSNotConfiguredFailsClosed proves the
// gcpkms credential strategy fails closed with a typed error when
// backends.gcpkms is not configured.
func TestInitializePlatformStore_GCPKMSNotConfiguredFailsClosed(t *testing.T) {
	s := newMinimalServer(t, platformStoreTestConfig("gcpkms"))
	// Backends.GCPKMS left nil.

	err := s.initializePlatformStore()
	require.Error(t, err)
	assert.Nil(t, s.platformStore)

	var unavailableErr *ErrPlatformStoreStrategyUnavailable
	require.ErrorAs(t, err, &unavailableErr)
	assert.Equal(t, "gcpkms", unavailableErr.Strategy)
}

// TestBuildGCPKMSPlatformSealer_RoundTripViaMockClient proves the reusable
// machinery buildGCPKMSPlatformSealer composes -- sealKeyAttributesFor,
// ensureSealKey and fixedKeyAttrsSealer -- seals and unseals correctly
// against a GCP KMS backend, using the same mock KMS client
// (gcpkms.MockKMSClient) that package's own round-trip test uses
// (pkg/backend/gcpkms/gcpkms_symmetric_test.go's
// TestSymmetricEncrypter_RoundTrip). See the awskms equivalent for why this
// targets the composition rather than buildGCPKMSPlatformSealer itself
// (which always dials Application Default Credentials via gcpkms.NewBackend
// and has no seam for a test client).
func TestBuildGCPKMSPlatformSealer_RoundTripViaMockClient(t *testing.T) {
	// The node seals its barrier with no cloud strategy; the platform store
	// seals with GCP KMS under a seal key made before keys carried their
	// owner label. Start-up adopts that configured system seal key
	// (go-xkms#3292) and creates none.
	mockClient := &gcpkms.MockKMSClient{}
	keyName := "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + seal.SealKeyCN
	mockClient.PutCryptoKey(&kmspb.CryptoKey{
		Name:            keyName,
		Purpose:         kmspb.CryptoKey_ENCRYPT_DECRYPT,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION},
		Primary: &kmspb.CryptoKeyVersion{
			Name:      keyName + "/cryptoKeyVersions/1",
			State:     kmspb.CryptoKeyVersion_ENABLED,
			Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION,
		},
	})
	mockClient.CreateCryptoKeyFunc = func(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
		t.Error("start-up created a seal key over the pre-upgrade one")
		return nil, errors.New("create refused")
	}

	backend, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mockClient)
	require.NoError(t, err)

	s := newMinimalServer(t, &config.Config{})
	keyAttrs := sealKeyAttributesFor(types.StoreGCPKMS)
	require.NoError(t, s.ensureSealKey(seal.StrategyGCPKMS, backend, keyAttrs), "start-up adopts the configured seal key")
	adopted, err := mockClient.GetCryptoKey(context.Background(), &kmspb.GetCryptoKeyRequest{Name: keyName})
	require.NoError(t, err)
	assert.NotEmpty(t, adopted.Labels, "the adopted key carries our owner")

	sealer := &fixedKeyAttrsSealer{inner: backend, attrs: keyAttrs}
	assert.True(t, sealer.CanSeal())

	ctx := context.Background()
	plaintext := []byte("platform-store secret sealed via GCP KMS")

	sealed, err := sealer.Seal(ctx, plaintext, nil)
	require.NoError(t, err)
	require.NotNil(t, sealed)

	got, err := sealer.Unseal(ctx, sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}
