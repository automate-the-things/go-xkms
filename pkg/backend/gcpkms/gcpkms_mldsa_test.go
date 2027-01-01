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
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestBackend_GenerateKey_PostQuantumRefusedTyped proves a backend that
// declares no post-quantum parameter set refuses to generate one with
// backend.ErrNotSupported, before anything is created in Cloud KMS. The case
// that also names a classical KeyAlgorithm is the one that matters: it must
// not yield the classical key in place of the post-quantum key asked for.
func TestBackend_GenerateKey_PostQuantumRefusedTyped(t *testing.T) {
	created := false
	client := &MockKMSClient{}
	client.CreateCryptoKeyFunc = func(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error) {
		created = true
		return nil, assert.AnError
	}
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	caps := b.Capabilities()
	assert.False(t, caps.QuantumSigning)
	assert.False(t, caps.KeyEncapsulation)
	assert.Empty(t, caps.KeyAlgorithms.MLDSA)
	assert.Empty(t, caps.KeyAlgorithms.MLKEM)

	for _, algorithm := range []types.QuantumAlgorithm{
		types.QuantumAlgorithmMLDSA44,
		types.QuantumAlgorithmMLDSA65,
		types.QuantumAlgorithmMLDSA87,
		types.QuantumAlgorithmMLKEM512,
		types.QuantumAlgorithmMLKEM768,
		types.QuantumAlgorithmMLKEM1024,
	} {
		for _, classical := range []x509.PublicKeyAlgorithm{x509.UnknownPublicKeyAlgorithm, x509.RSA, x509.ECDSA} {
			t.Run(string(algorithm)+"/"+classical.String(), func(t *testing.T) {
				created = false
				key, err := b.GenerateKey(context.Background(), &types.KeyAttributes{
					CN:                "pq-refused",
					KeyType:           backend.KEY_TYPE_SIGNING,
					StoreType:         backend.STORE_GCPKMS,
					KeyAlgorithm:      classical,
					QuantumAttributes: &types.QuantumAttributes{Algorithm: algorithm},
				})
				require.ErrorIs(t, err, backend.ErrNotSupported)
				assert.Contains(t, err.Error(), string(algorithm))
				assert.Nil(t, key)
				assert.False(t, created, "a refused key must not be created in Cloud KMS")
			})
		}
	}
}
