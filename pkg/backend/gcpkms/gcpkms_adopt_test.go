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
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Row ca-continuity (#3061), slice 2, and go-xkms#3292: a Cloud KMS key
// carries its owner in its labels, so it outlives the metadata record that
// names it. AdoptKey brings a key made outside go-xkms (no labels of ours)
// under it: it checks it is the key asked for, writes the owner labels and
// the record, and creates no key.

var _ types.KeyAdopter = (*Backend)(nil)

// newAdoptKMS returns a mock that, like Cloud KMS, reports NotFound for a
// key it does not hold.
func newAdoptKMS() *MockKMSClient {
	m := &MockKMSClient{}
	m.GetCryptoKeyFunc = func(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
		if key, ok := m.keys[req.Name]; ok {
			return key, nil
		}
		return nil, status.Error(codes.NotFound, req.Name+" not found")
	}
	return m
}

// newAdoptBackend returns a backend over client with an empty metadata
// store, as a node starts after its data directory is wiped.
func newAdoptBackend(t *testing.T, client *MockKMSClient) *Backend {
	t.Helper()
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)
	return b
}

func adoptRSAAttrs(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{CN: cn, KeyType: backend.KEY_TYPE_SIGNING, StoreType: backend.STORE_GCPKMS, KeyAlgorithm: x509.RSA}
}

// plantExternalKey plants an RSA-2048 signing key made outside go-xkms,
// with no labels of ours, named cn.
func plantExternalKey(client *MockKMSClient, cn string) {
	client.PutCryptoKey(&kmspb.CryptoKey{
		Name:            "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + cn,
		Purpose:         kmspb.CryptoKey_ASYMMETRIC_SIGN,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256},
		Labels:          map[string]string{"team": "pki"},
	})
}

func TestAdoptKey_AfterMetadataLoss(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	attrs := adoptRSAAttrs("continuity-root")

	before := newAdoptBackend(t, client)
	signer, err := before.GenerateRSA(ctx, attrs)
	require.NoError(t, err)

	// The owner label is on the key: a wiped store loses nothing.
	after := newAdoptBackend(t, client)
	_, err = after.GetKey(ctx, attrs)
	require.NoError(t, err, "the key's labels name its owner")
	kept, err := after.Signer(ctx, attrs)
	require.NoError(t, err)
	require.True(t, signer.Public().(interface{ Equal(x crypto.PublicKey) bool }).Equal(kept.Public()), "the key is the original key")

	// A key that carries our labels is never adopted by another tenant. Its
	// owner rewrites the lost record, the labels unchanged; once the record
	// exists the key is not adopted again (go-xkms#3292).
	other := *attrs
	other.TenantID = "another-tenant"
	require.ErrorIs(t, after.AdoptKey(ctx, &other, nil), ErrKeyTenantMismatch)
	labels := client.keys[after.cryptoKeyName(attrs.CN)].Labels
	require.NoError(t, after.AdoptKey(ctx, attrs, nil), "the owner rewrites the lost record")
	require.Equal(t, labels, client.keys[after.cryptoKeyName(attrs.CN)].Labels, "the owner labels are unchanged")
	require.ErrorIs(t, after.AdoptKey(ctx, attrs, nil), ErrKeyTenantMismatch)
	require.Len(t, client.keys, 1, "adoption creates no KMS key")
}

func TestAdoptKey_ExternalKey(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	attrs := adoptRSAAttrs("continuity-root")
	plantExternalKey(client, attrs.CN)

	b := newAdoptBackend(t, client)
	_, err := b.GetKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyTenantMismatch, "a key without our labels is nobody's")
	require.ErrorIs(t, err, ErrKeyNotAdopted, "a key without our labels is reported as not adopted")
	require.False(t, errors.Is(err, backend.ErrKeyNotFound), "an existing key is never reported absent")

	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	_, err = b.GetKey(ctx, attrs)
	require.NoError(t, err, "AdoptKey writes the owner labels")
	_, err = b.Signer(ctx, attrs)
	require.NoError(t, err)
	require.Len(t, client.keys, 1, "adoption creates no KMS key")
	require.Equal(t, "pki", client.keys[b.cryptoKeyName(attrs.CN)].Labels["team"], "adoption keeps the key's other labels")
}

// TestAdoptKey_SymmetricKey: a symmetric CryptoKey made before go-xkms wrote
// owner labels is ErrKeyNotAdopted until adopted, and AdoptKey takes it
// under go-xkms without creating a key or a version (go-xkms#3292).
func TestAdoptKey_SymmetricKey(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	attrs := &types.KeyAttributes{
		CN:                 "seal-key",
		KeyType:            backend.KEY_TYPE_ENCRYPTION,
		StoreType:          backend.STORE_GCPKMS,
		SymmetricAlgorithm: types.SymmetricAES256GCM,
	}
	client.PutCryptoKey(&kmspb.CryptoKey{
		Name:            "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + attrs.CN,
		Purpose:         kmspb.CryptoKey_ENCRYPT_DECRYPT,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION},
		Primary: &kmspb.CryptoKeyVersion{
			Name:      "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/" + attrs.CN + "/cryptoKeyVersions/1",
			State:     kmspb.CryptoKeyVersion_ENABLED,
			Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION,
		},
	})

	b := newAdoptBackend(t, client)
	_, err := b.GetSymmetricKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted)
	_, err = b.GenerateSymmetricKey(ctx, attrs)
	require.Error(t, err, "an existing key of the name is never replaced")
	require.Len(t, client.keys, 1)

	// A symmetric key has no public key to compare: an expected one is
	// refused, and nothing is written.
	public, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	require.ErrorIs(t, b.AdoptKey(ctx, attrs, public.Public()), backend.ErrNotSupported)
	_, err = b.GetSymmetricKey(ctx, attrs)
	require.ErrorIs(t, err, ErrKeyNotAdopted, "a refused adoption leaves the key unadopted")

	require.NoError(t, b.AdoptKey(ctx, attrs, nil))
	_, err = b.GetSymmetricKey(ctx, attrs)
	require.NoError(t, err)
	require.Len(t, client.keys, 1, "adoption creates no KMS key")
	require.ErrorIs(t, b.AdoptKey(ctx, attrs, nil), ErrKeyTenantMismatch, "an adopted key is never adopted again")

	// A symmetric key is not adopted as a signing key.
	signing := adoptRSAAttrs("seal-key")
	other := newAdoptKMS()
	other.PutCryptoKey(&kmspb.CryptoKey{
		Name:            "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/seal-key",
		Purpose:         kmspb.CryptoKey_ENCRYPT_DECRYPT,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION},
	})
	require.ErrorIs(t, newAdoptBackend(t, other).AdoptKey(ctx, signing, nil), ErrAdoptedKeyMismatch)
}

func TestAdoptKey_WrongAlgorithmRefused(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		attrs  *types.KeyAttributes
		mutate func(*kmspb.CryptoKey)
	}{
		{"other algorithm", &types.KeyAttributes{CN: "continuity-root", KeyType: backend.KEY_TYPE_SIGNING, StoreType: backend.STORE_GCPKMS, KeyAlgorithm: x509.ECDSA}, nil},
		{"other key size", &types.KeyAttributes{CN: "continuity-root", KeyType: backend.KEY_TYPE_SIGNING, StoreType: backend.STORE_GCPKMS, KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 3072}}, nil},
		{"other purpose", adoptRSAAttrs("continuity-root"), func(k *kmspb.CryptoKey) { k.Purpose = kmspb.CryptoKey_ASYMMETRIC_DECRYPT }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := newAdoptKMS()
			plantExternalKey(client, "continuity-root")
			if tc.mutate != nil {
				for _, k := range client.keys {
					tc.mutate(k)
				}
			}

			after := newAdoptBackend(t, client)
			err := after.AdoptKey(ctx, tc.attrs, nil)
			require.ErrorIs(t, err, ErrAdoptedKeyMismatch)
			_, err = after.GetKey(ctx, tc.attrs)
			require.ErrorIs(t, err, ErrKeyTenantMismatch, "a refused adoption writes no label")
			require.False(t, recordExists(t, after.config, tc.attrs.CN), "a refused adoption writes no record")
		})
	}
}

func TestAdoptKey_NoRemoteKey(t *testing.T) {
	b := newAdoptBackend(t, newAdoptKMS())
	err := b.AdoptKey(context.Background(), adoptRSAAttrs("never-created"), nil)
	require.True(t, errors.Is(err, backend.ErrKeyNotFound), "AdoptKey error = %v, want ErrKeyNotFound", err)
}

// TestAdoptKey_RSADecryptKey proves an existing RSA ASYMMETRIC_DECRYPT key
// is adopted as the decryption key it is, and Decrypter then opens data
// encrypted to it before adoption; a request for a signing key refuses it.
func TestAdoptKey_RSADecryptKey(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pemText := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))

	client := newAdoptKMS()
	keyName := "projects/test-project/locations/us-central1/keyRings/test-keyring/cryptoKeys/wrap-key"
	client.PutCryptoKey(&kmspb.CryptoKey{
		Name:            keyName,
		Purpose:         kmspb.CryptoKey_ASYMMETRIC_DECRYPT,
		VersionTemplate: &kmspb.CryptoKeyVersionTemplate{Algorithm: kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256},
	})
	client.GetPublicKeyFunc = func(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
		return &kmspb.PublicKey{Pem: pemText, Algorithm: kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256}, nil
	}
	client.AsymmetricDecryptFunc = func(ctx context.Context, req *kmspb.AsymmetricDecryptRequest, opts ...interface{}) (*kmspb.AsymmetricDecryptResponse, error) {
		pt, err := rsa.DecryptOAEP(sha256.New(), nil, priv, req.Ciphertext, nil)
		if err != nil {
			return nil, err
		}
		return &kmspb.AsymmetricDecryptResponse{Plaintext: pt, PlaintextCrc32C: wrapperspb.Int64(int64(crc32c(pt)))}, nil
	}
	b := newAdoptBackend(t, client)
	ctx := context.Background()

	plaintext := []byte("sealed before adoption")
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, plaintext, nil)
	require.NoError(t, err)

	signing := adoptRSAAttrs("wrap-key")
	require.ErrorIs(t, b.AdoptKey(ctx, signing, nil), ErrAdoptedKeyMismatch,
		"a request for a signing key must not adopt a decryption key")

	attrs := &types.KeyAttributes{CN: "wrap-key", KeyType: types.KeyTypeEncryption, StoreType: backend.STORE_GCPKMS, KeyAlgorithm: x509.RSA}
	require.NoError(t, b.AdoptKey(ctx, attrs, nil))

	dec, err := b.Decrypter(ctx, attrs)
	require.NoError(t, err)
	got, err := dec.Decrypt(rand.Reader, ciphertext, &rsa.OAEPOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	require.Equal(t, plaintext, got)
}

// mainKMSClient carries only the exported KMSClient method set, as a
// caller's own client written against it does.
type mainKMSClient struct{ KMSClient }

// TestClientWithExportedMethodSetOnly proves a client with only the exported
// method set still builds a backend that creates and signs, and that
// AdoptKey on it fails with backend.ErrNotSupported and labels nothing.
func TestClientWithExportedMethodSetOnly(t *testing.T) {
	ctx := context.Background()
	client := newAdoptKMS()
	b, err := NewBackendWithClient(&Config{
		ProjectID:   "test-project",
		LocationID:  "us-central1",
		KeyRingID:   "test-keyring",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mainKMSClient{client})
	require.NoError(t, err)

	own := adoptRSAAttrs("main-set-key")
	_, err = b.GenerateRSA(ctx, own)
	require.NoError(t, err)
	signer, err := b.Signer(ctx, own)
	require.NoError(t, err)
	digest := sha256.Sum256([]byte("payload"))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)

	plantExternalKey(client, "main-set-external")
	before := map[string]string{}
	for name, key := range client.keys {
		if strings.HasSuffix(name, "/main-set-external") {
			for k, v := range key.Labels {
				before[k] = v
			}
		}
	}
	require.ErrorIs(t, b.AdoptKey(ctx, adoptRSAAttrs("main-set-external"), nil), backend.ErrNotSupported)
	for name, key := range client.keys {
		if strings.HasSuffix(name, "/main-set-external") {
			require.Equal(t, before, key.Labels, "a refused adoption leaves the labels as they were")
		}
	}
}
