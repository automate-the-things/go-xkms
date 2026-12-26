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

package seal

import (
	"bytes"
	"context"
	"hash/crc32"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/gcpkms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const gcpSealKeyName = "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + SealKeyCN

// keyBoundKMS returns a mock whose ciphertext names the key it was made
// under, so only that key opens it, and whose create calls are counted.
func keyBoundKMS(creates *int) *gcpkms.MockKMSClient {
	castagnoli := crc32.MakeTable(crc32.Castagnoli)
	m := &gcpkms.MockKMSClient{}
	m.EncryptFunc = func(_ context.Context, req *kmspb.EncryptRequest, _ ...interface{}) (*kmspb.EncryptResponse, error) {
		ct := append([]byte(req.Name+"\x00"), req.Plaintext...)
		return &kmspb.EncryptResponse{Name: req.Name, Ciphertext: ct,
			CiphertextCrc32C: wrapperspb.Int64(int64(crc32.Checksum(ct, castagnoli)))}, nil
	}
	m.DecryptFunc = func(_ context.Context, req *kmspb.DecryptRequest, _ ...interface{}) (*kmspb.DecryptResponse, error) {
		pt, ok := bytes.CutPrefix(req.Ciphertext, []byte(req.Name+"\x00"))
		if !ok {
			return nil, status.Error(codes.InvalidArgument, "ciphertext was made under another key")
		}
		return &kmspb.DecryptResponse{Plaintext: pt,
			PlaintextCrc32C: wrapperspb.Int64(int64(crc32.Checksum(pt, castagnoli)))}, nil
	}
	keys := map[string]*kmspb.CryptoKey{}
	m.GetCryptoKeyFunc = func(_ context.Context, req *kmspb.GetCryptoKeyRequest, _ ...interface{}) (*kmspb.CryptoKey, error) {
		if key, ok := keys[req.Name]; ok {
			return key, nil
		}
		return nil, status.Error(codes.NotFound, req.Name+" not found")
	}
	var hook func(context.Context, *kmspb.CreateCryptoKeyRequest, ...interface{}) (*kmspb.CryptoKey, error)
	hook = func(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
		*creates++
		m.CreateCryptoKeyFunc = nil
		defer func() { m.CreateCryptoKeyFunc = hook }()
		key, err := m.CreateCryptoKey(ctx, req, opts...)
		if err == nil {
			keys[key.Name] = key
		}
		return key, err
	}
	m.CreateCryptoKeyFunc = hook
	return m
}

// TestBuildCloudKMSStrategy_GCPKMS_PreUpgradeSealKeyAdopted (go-xkms#3292):
// a seal key made before owner labels has none, and the root key was sealed
// under it. EnsureSealKey alone provisions nothing over it
// (ErrSealKeyNotAdopted naming AdoptKey); the start-up path,
// BuildCloudKMSStrategy, adopts the node's own seal key and the root key
// sealed under the old key opens. No key is created.
func TestBuildCloudKMSStrategy_GCPKMS_PreUpgradeSealKeyAdopted(t *testing.T) {
	ctx := context.Background()
	creates := 0
	client := keyBoundKMS(&creates)
	newBackend := func() *gcpkms.Backend {
		b, err := gcpkms.NewBackendWithClient(&gcpkms.Config{
			ProjectID:   "test-project",
			LocationID:  "us-central1",
			KeyRingID:   "test-keyring",
			KeyStorage:  storage.New(),
			CertStorage: storage.New(),
		}, client)
		require.NoError(t, err)
		t.Cleanup(func() { _ = b.Close() })
		return b
	}

	old, err := BuildCloudKMSStrategy(ctx, StrategyGCPKMS, types.StoreGCPKMS, newBackend())
	require.NoError(t, err)
	require.Equal(t, 1, creates)
	rootKey := []byte("0123456789abcdef0123456789abcdef")
	sealed, err := old.SealRootKey(ctx, rootKey, Credentials{})
	require.NoError(t, err)

	// Pre-upgrade: the same key, without labels.
	key, err := client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{Name: gcpSealKeyName})
	require.NoError(t, err)
	key.Labels = nil

	upgraded := newBackend()
	err = EnsureSealKey(ctx, StrategyGCPKMS, upgraded, SealKeyAttributes(types.StoreGCPKMS))
	require.ErrorIs(t, err, backend.ErrKeyNotAdopted)
	var notAdopted *ErrSealKeyNotAdopted
	require.ErrorAs(t, err, &notAdopted)
	require.Contains(t, err.Error(), "AdoptKey")
	require.Equal(t, 1, creates, "no new seal key")

	strategy, err := BuildCloudKMSStrategy(ctx, StrategyGCPKMS, types.StoreGCPKMS, upgraded)
	require.NoError(t, err, "start-up adopts the node's own seal key")
	require.Equal(t, 1, creates, "adoption creates no key")
	unsealed, err := strategy.UnsealRootKey(ctx, sealed, Credentials{})
	require.NoError(t, err)
	require.Equal(t, rootKey, unsealed)

	require.NoError(t, EnsureSealKey(ctx, StrategyGCPKMS, upgraded, SealKeyAttributes(types.StoreGCPKMS)), "the adopted key is ours")
}
