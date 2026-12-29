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

//go:build awskms

package server

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	platformSealerCases[seal.StrategyAWSKMS] = platformSealerCase{
		provider: cloudidentity.ProviderAWS,
		configure: func(cfg *config.Config, setting string) {
			cfg.Backends.AWSKMS = &config.AWSKMSConfig{
				Region:           "us-east-1",
				AccessKey:        "static-key",
				SecretKey:        &types.SecretValue{Raw: "credential://static"},
				CredentialSource: setting,
			}
		},
		source: func(t *testing.T, s *Server) (cloudidentity.Source, error) {
			got, err := s.awsKMSPlatformSealerConfig()
			if err != nil {
				return nil, err
			}
			require.Empty(t, got.AccessKeyID)
			require.Empty(t, got.SecretAccessKey)
			return got.Credentials, nil
		},
	}
}

// TestInitializePlatformStore_AWSKMSNotConfiguredFailsClosed proves the
// awskms credential strategy fails closed with a typed error when
// backends.awskms is not configured, exactly like tpm2's equivalent check
// -- never a silent skip.
func TestInitializePlatformStore_AWSKMSNotConfiguredFailsClosed(t *testing.T) {
	s := newMinimalServer(t, platformStoreTestConfig("awskms"))
	// Backends.AWSKMS left nil.

	err := s.initializePlatformStore()
	require.Error(t, err)
	assert.Nil(t, s.platformStore)

	var unavailableErr *ErrPlatformStoreStrategyUnavailable
	require.ErrorAs(t, err, &unavailableErr)
	assert.Equal(t, "awskms", unavailableErr.Strategy)
}

// TestBuildAWSKMSPlatformSealer_RoundTripViaMockClient proves the reusable
// machinery buildAWSKMSPlatformSealer composes -- sealKeyAttributesFor,
// ensureSealKey (seal_strategies.go, shared with the barrier's own awskms
// strategy) and fixedKeyAttrsSealer -- seals and unseals correctly against
// an AWS KMS backend, using the SAME mock KMS client
// (awskms.MockKMSClient) that package's own sealer tests use
// (pkg/backend/awskms/sealer_test.go's TestSealUnseal_Success). It exercises
// the composition directly, rather than buildAWSKMSPlatformSealer itself,
// because that function dials AWS via awskms.NewBackend and has no seam for a
// test client. TestPlatformSealer_TakesCredentialFromSource and
// TestPlatformSealer_AWSKMSSignsWithTheSource cover its credential.
func TestBuildAWSKMSPlatformSealer_RoundTripViaMockClient(t *testing.T) {
	plaintext := []byte("platform-store secret sealed via AWS KMS")
	ciphertext := []byte("mock-ciphertext-blob")

	mockClient := &awskms.MockKMSClient{
		EncryptFunc: func(_ context.Context, _ *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
			return &kms.EncryptOutput{CiphertextBlob: ciphertext, KeyId: aws.String("test-key-id")}, nil
		},
		DecryptFunc: func(_ context.Context, params *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
			if !bytes.Equal(params.CiphertextBlob, ciphertext) {
				return nil, assert.AnError
			}
			return &kms.DecryptOutput{Plaintext: plaintext, KeyId: aws.String("test-key-id")}, nil
		},
		DescribeKeyFunc: func(_ context.Context, _ *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String("test-key-id")}}, nil
		},
		// ensureSealKey provisions a real CMK on first use (go-xkms#839), so
		// the mock must answer CreateKey with the key ID it then addresses.
		CreateKeyFunc: func(_ context.Context, _ *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String("test-key-id")}}, nil
		},
	}

	backend, err := awskms.NewBackendWithClient(&awskms.Config{
		Region:      "us-east-1",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, mockClient)
	require.NoError(t, err)

	s := newMinimalServer(t, &config.Config{})
	keyAttrs := sealKeyAttributesFor(types.StoreAWSKMS)
	require.NoError(t, s.ensureSealKey(seal.StrategyAWSKMS, backend, keyAttrs))

	sealer := &fixedKeyAttrsSealer{inner: backend, attrs: keyAttrs}
	assert.True(t, sealer.CanSeal())

	ctx := context.Background()
	sealed, err := sealer.Seal(ctx, plaintext, nil)
	require.NoError(t, err)
	require.NotNil(t, sealed)
	assert.Equal(t, ciphertext, sealed.Ciphertext)

	got, err := sealer.Unseal(ctx, sealed, nil)
	require.NoError(t, err)
	assert.Equal(t, plaintext, got)
}

// TestPlatformSealer_AWSKMSSignsWithTheSource proves the start itself: the
// request that provisions the seal key is signed with the key of the named
// source, with another in the environment.
func TestPlatformSealer_AWSKMSSignsWithTheSource(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "environment-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "environment-secret")
	withPlatformSources(t, platformSealerDocuments(t))
	signed := make(chan string, 16)
	kmsEndpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"AccessDeniedException"}`)
	}))
	t.Cleanup(kmsEndpoint.Close)

	for _, setting := range []string{"instance", "preseal"} {
		cfg := platformStoreTestConfig("awskms")
		cfg.Backends.AWSKMS = &config.AWSKMSConfig{
			Region: "us-east-1", Endpoint: kmsEndpoint.URL, CredentialSource: setting,
		}
		s := newMinimalServer(t, cfg)
		openInMemoryDatastore(t, s)
		err := s.initializePlatformStore()
		require.ErrorContains(t, err, "AccessDeniedException")
		assert.Nil(t, s.platformStore)
		require.NotEmpty(t, signed)
		for range len(signed) {
			assert.Contains(t, <-signed, "Credential="+setting+"-key/")
		}
	}
}
