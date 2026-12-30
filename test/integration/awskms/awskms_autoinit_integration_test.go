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
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAutoInitialize_AWSKMSSigns proves an SDK caller reaches the backend with
// nothing but its settings: xkms.AutoInitialize builds it against
// the Floci emulator, the service generates a key and signs with it, and
// the key's metadata lands under the backend's own prefix of the Datastore
// (#3492).
func TestAutoInitialize_AWSKMSSigns(t *testing.T) {
	ctx := context.Background()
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

	secretKey, err := types.NewLiteralSecretValue(ctx, []byte("test"))
	require.NoError(t, err)

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	datastore := storage.New()
	require.NoError(t, xkms.AutoInitialize(&xkms.AutoConfig{
		KeyUseAudit:    audittest.Discard{},
		Datastore:      datastore,
		DefaultBackend: string(xkms.BackendAWSKMS),
		BackendConfigs: map[xkms.BackendType]map[string]interface{}{
			xkms.BackendAWSKMS: {
				"region":     region,
				"endpoint":   endpoint,
				"access_key": "test",
				"secret_key": secretKey,
			},
		},
	}))

	key, err := xkms.GenerateKeyWithBackend(ctx, string(xkms.BackendAWSKMS), &types.KeyAttributes{
		CN:            fmt.Sprintf("autoinit-%d", time.Now().UnixNano()),
		KeyAlgorithm:  x509.ECDSA,
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AWSKMS,
		Hash:          crypto.SHA256,
		ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
	})
	require.NoError(t, err)
	signer, ok := key.(crypto.Signer)
	require.True(t, ok, "generated key must sign, got %T", key)
	public, ok := signer.Public().(*ecdsa.PublicKey)
	require.True(t, ok, "public key must be ECDSA, got %T", signer.Public())

	digest := sha256.Sum256([]byte("signed through xkms.AutoInitialize"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	assert.True(t, ecdsa.VerifyASN1(public, digest[:], signature), "signature must verify")

	metadata, err := datastore.List(ctx, "awskms/")
	require.NoError(t, err)
	assert.NotEmpty(t, metadata, "key metadata must be kept in the Datastore")
}
