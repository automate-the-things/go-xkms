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

package ca

import (
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestCA_AdoptsConfiguredKey_GCPKMS is the GCP KMS row of
// assertCAAdoptsConfiguredKey: both keys carry no labels of ours, as keys
// made before this release do.
func TestCA_AdoptsConfiguredKey_GCPKMS(t *testing.T) {
	client := &gcpkms.MockKMSClient{}
	for _, cn := range []string{"root.example", "other.example"} {
		client.PutCryptoKey(&kmspb.CryptoKey{
			Name:            "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + cn,
			Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
		})
	}
	b, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)
	t.Cleanup(func() { _ = b.Close() })

	assertCAAdoptsConfiguredKey(t, b, types.StoreGCPKMS, "root.example", "other.example")
}
