//go:build awskms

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

package xkms

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	FactoryConfigs[BackendAWSKMS] = func(c map[string]interface{}) (interface{}, error) { return awsKMSFactoryConfig(c) }
	cloudFactoryCases = append(cloudFactoryCases, cloudFactoryCase{
		backend:  BackendAWSKMS,
		settings: map[string]interface{}{"region": "us-east-1"},
		build: func(settings map[string]interface{}) (cloudFactoryConfig, error) {
			cfg, err := awsKMSFactoryConfig(settings)
			if err != nil {
				return cloudFactoryConfig{}, err
			}
			return cloudFactoryConfig{validate: cfg.Validate, keyStorage: cfg.KeyStorage, certStorage: cfg.CertStorage}, nil
		},
	})
}

// A config awskms.NewBackend rejects yields a nil interface, not one holding
// a nil pointer.
func TestNewAWSKMSKeyProvider_InvalidConfigReturnsNil(t *testing.T) {
	kp, err := newAWSKMSKeyProvider(map[string]interface{}{})
	require.Error(t, err)
	require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
}

// TestAWSKMSFactory_SourceLeavesStaticSecretsClosed proves that with a
// credential source the static secrets are checked but not opened, so one that
// does not resolve stops only the backend that would use it.
func TestAWSKMSFactory_SourceLeavesStaticSecretsClosed(t *testing.T) {
	for _, key := range []string{"secret_key", "session_token"} {
		settings := map[string]interface{}{
			"region": "us-east-1", key: &types.SecretValue{Raw: "env://NOT_RESOLVED"},
		}
		_, err := awsKMSFactoryConfig(settings)
		var unresolved *types.SecretReferenceUnresolvedError
		require.ErrorAs(t, err, &unresolved, key)

		source := &noSource{name: "aws"}
		settings["credential_source"] = source
		cfg, err := awsKMSFactoryConfig(settings)
		require.NoError(t, err, key)
		require.Same(t, source, cfg.Credentials, key)
		require.Empty(t, cfg.SecretAccessKey, key)
		require.Empty(t, cfg.SessionToken, key)

		settings[key] = "plain"
		_, err = awsKMSFactoryConfig(settings)
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, key)
		delete(settings, "credential_source")
		_, err = awsKMSFactoryConfig(settings)
		require.ErrorIs(t, err, ErrInvalidBackendConfigValue, key)
	}
}

// TestAutoInitialize_AWSKMSSavesCertInSharedStore proves the same for a cloud
// backend: with the derived cert_storage and with one the caller gave, the
// certificate lands in the shared "certs/" view.
func TestAutoInitialize_AWSKMSSavesCertInSharedStore(t *testing.T) {
	settings := func() map[string]interface{} {
		return map[string]interface{}{
			"region":     "us-east-1",
			"access_key": "test",
			"secret_key": testSecret(t, "test"),
		}
	}

	t.Run("derived cert_storage", func(t *testing.T) {
		requireCertInSharedStore(t, BackendAWSKMS, storage.New(), settings())
	})

	t.Run("caller cert_storage", func(t *testing.T) {
		callerCerts := storage.New()
		own := settings()
		own["cert_storage"] = callerCerts
		requireCertInSharedStore(t, BackendAWSKMS, storage.New(), own)
		saved, err := callerCerts.List(context.Background(), "")
		require.NoError(t, err)
		require.Empty(t, saved, "the backend must write no certificate to the caller's cert_storage")
	})
}

// An AWS KMS key stored under a ChaCha20 name is AES-256-GCM: more
// operations than AES-GCM allows are refused for it, and it still rotates,
// to a version stored under the algorithm it has (#3266).
func TestAWSKMS_KeyStoredAsChaCha20IsLimitedAndRotates(t *testing.T) {
	ctx := context.Background()
	keys := storage.New()
	require.NoError(t, storage.SaveKey(ctx, keys, "old", []byte(
		`{"key_id":"id-1","key_spec":"SYMMETRIC_DEFAULT","key_type":"SECRET","algorithm":"chacha20-poly1305","cn":"old"}`)))
	provider, err := awskms.NewBackendWithClient(&awskms.Config{Region: "us-east-1", KeyStorage: keys, CertStorage: storage.New()},
		&awskms.MockKMSClient{CreateKeyFunc: func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String("id-2")}}, nil
		}})
	require.NoError(t, err)
	b, err := New(&BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	svc := schedulerService(t, b)

	limit := func(operations uint64) error {
		_, err := svc.SetKeySafety(ctxFor(""), &transport.SetKeySafetyRequest{Backend: "software", KeyID: "old", MaxOperations: operations})
		return err
	}
	var invalid *InvalidKeyPolicyError
	require.ErrorAs(t, limit(keypolicy.MaxGCMInvocations+1), &invalid)
	assert.Equal(t, "max_operations", invalid.Field)
	require.NoError(t, limit(keypolicy.MaxGCMInvocations))

	_, err = svc.RotateKey(ctxFor(""), &transport.RotateKeyRequest{Backend: "software", KeyID: "old"})
	require.NoError(t, err)
	k, err := svc.resolveKeyIn(systemCtx(), "software", "old")
	require.NoError(t, err)
	v, err := k.current()
	require.NoError(t, err)
	assert.Equal(t, uint32(2), v.number)
	assert.Equal(t, types.SymmetricAES256GCM, v.attrs.SymmetricAlgorithm)
}
