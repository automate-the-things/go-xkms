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

//go:build integration && awskms

package integration

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/require"
)

// Row ca-continuity (#3061), slice 2, against the Floci KMS emulator: a key
// in external custody outlives its metadata record. A backend on an empty
// metadata store adopts the key by its alias and signs with it, and no
// second KMS key is created.

// flociKMSClient returns a KMS client for the Floci endpoint the suite's
// compose file starts, and the region it serves.
func flociKMSClient(t *testing.T) (*kms.Client, string) {
	t.Helper()
	endpoint := os.Getenv("AWS_ENDPOINT_URL")
	if endpoint == "" {
		endpoint = os.Getenv("FLOCI_ENDPOINT")
	}
	if endpoint == "" {
		endpoint = "http://localhost:4566"
	}
	region := os.Getenv("AWS_REGION")
	if region == "" {
		region = "us-east-1"
	}
	cfg, err := config.LoadDefaultConfig(context.Background(),
		config.WithRegion(region),
		config.WithEndpointResolverWithOptions(
			aws.EndpointResolverWithOptionsFunc(
				func(service, region string, options ...interface{}) (aws.Endpoint, error) {
					return aws.Endpoint{URL: endpoint, SigningRegion: region}, nil
				},
			),
		),
	)
	require.NoError(t, err, "load AWS config")
	return kms.NewFromConfig(cfg), region
}

// newFlociBackend returns an AWS KMS backend over client with a fresh,
// empty metadata store: each call stands for one start of a deployment
// whose data directory was wiped.
func newFlociBackend(t *testing.T, client *kms.Client, region string) *awskms.Backend {
	t.Helper()
	b, err := awskms.NewBackendWithClient(&awskms.Config{
		Region:      region,
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err, "create AWS KMS backend")
	t.Cleanup(func() { _ = b.Close() })
	return b
}

// countKMSKeys counts every key the emulator holds.
func countKMSKeys(t *testing.T, client *kms.Client) int {
	t.Helper()
	n := 0
	p := kms.NewListKeysPaginator(client, &kms.ListKeysInput{})
	for p.HasMorePages() {
		page, err := p.NextPage(context.Background())
		require.NoError(t, err, "list KMS keys")
		n += len(page.Keys)
	}
	return n
}

func TestAWSKMSFloci_AdoptKeyAfterMetadataLoss(t *testing.T) {
	ctx := context.Background()
	client, region := flociKMSClient(t)

	attrs := &types.KeyAttributes{
		CN:           fmt.Sprintf("continuity-root-%d", time.Now().UnixNano()),
		KeyAlgorithm: x509.ECDSA,
		KeyType:      backend.KEY_TYPE_SIGNING,
		StoreType:    backend.STORE_AWSKMS,
		Hash:         crypto.SHA256,
		Custody:      types.KeyCustodyModeExternal,
	}

	before := newFlociBackend(t, client, region)
	_, err := before.CreateKey(attrs)
	require.NoError(t, err, "create the key in external custody")
	original, err := before.Signer(ctx, attrs)
	require.NoError(t, err)
	keysBefore := countKMSKeys(t, client)

	// The data directory is wiped: a new backend has no record of the key.
	after := newFlociBackend(t, client, region)
	t.Cleanup(func() { _ = after.DeleteKey(ctx, attrs) })
	_, err = after.GetKey(ctx, attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "the wiped store has no record")

	// A request for another algorithm under the same name is refused and
	// writes no record.
	wrong := *attrs
	wrong.KeyAlgorithm = x509.RSA
	wrong.RSAAttributes = &types.RSAAttributes{KeySize: 2048}
	require.ErrorIs(t, after.AdoptKey(ctx, &wrong, nil), awskms.ErrAdoptedKeyMismatch)
	_, err = after.GetKey(ctx, attrs)
	require.ErrorIs(t, err, backend.ErrKeyNotFound, "a refused adoption writes no record")

	require.NoError(t, after.AdoptKey(ctx, attrs, nil), "adopt the key by its alias")
	adopted, err := after.Signer(ctx, attrs)
	require.NoError(t, err, "signer after adoption")
	pub, ok := original.Public().(*ecdsa.PublicKey)
	require.True(t, ok, "the original key is ECDSA")
	require.True(t, pub.Equal(adopted.Public()), "the adopted key is the original key")
	require.Equal(t, keysBefore, countKMSKeys(t, client), "adoption creates no KMS key")

	digest := sha256.Sum256([]byte("ca-continuity"))
	sig, err := adopted.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err, "sign with the adopted key")
	require.True(t, ecdsa.VerifyASN1(pub, digest[:], sig), "the adopted key's signature verifies under the original public key")
}
