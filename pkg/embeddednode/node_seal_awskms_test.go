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

//go:build awskms

package embeddednode

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/cloudidentity"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func init() {
	cloudSealCredentialCases[seal.StrategyAWSKMS] = cloudSealCredentialCase{
		provider: cloudidentity.ProviderAWS,
		scope:    "",
		configure: func(cfg *config.Config, setting string) {
			cfg.Backends.AWSKMS = &config.AWSKMSConfig{
				Region:           "us-east-1",
				AccessKey:        "static-key",
				SecretKey:        &types.SecretValue{Raw: "credential://static"},
				CredentialSource: setting,
			}
		},
		source: func(t *testing.T, cfg *config.Config) (cloudidentity.Source, error) {
			got, err := awsKMSNodeSealConfig(cfg, storage.NewMemory(), ownPresealRead(cfg, testLogger()))
			if err != nil {
				return nil, err
			}
			require.Empty(t, got.AccessKeyID)
			require.Empty(t, got.SecretAccessKey)
			return got.Credentials, nil
		},
	}
}

// awsNodeSealKeyID is the key ID the mock AWS account assigns the seal key.
const awsNodeSealKeyID = "node-seal-cmk"

// awsNodeSealAccount is a mock AWS account holding at most one CMK: it
// creates the key once and encrypts under it, so a second boot only unseals
// if the node seal found the key the first boot created.
func awsNodeSealAccount(createKeyCalls *int) *awskms.MockKMSClient {
	return &awskms.MockKMSClient{
		DescribeKeyFunc: func(_ context.Context, params *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			if aws.ToString(params.KeyId) != awsNodeSealKeyID || *createKeyCalls == 0 {
				return nil, &kmstypes.NotFoundException{Message: aws.String("key does not exist")}
			}
			return &kms.DescribeKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: params.KeyId}}, nil
		},
		CreateKeyFunc: func(_ context.Context, _ *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			*createKeyCalls++
			return &kms.CreateKeyOutput{KeyMetadata: &kmstypes.KeyMetadata{KeyId: aws.String(awsNodeSealKeyID)}}, nil
		},
		CreateAliasFunc: func(_ context.Context, _ *kms.CreateAliasInput, _ ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			return &kms.CreateAliasOutput{}, nil
		},
		EncryptFunc: func(_ context.Context, params *kms.EncryptInput, _ ...func(*kms.Options)) (*kms.EncryptOutput, error) {
			ct := append([]byte(aws.ToString(params.KeyId)+":"), params.Plaintext...)
			return &kms.EncryptOutput{CiphertextBlob: ct, KeyId: params.KeyId}, nil
		},
		DecryptFunc: func(_ context.Context, params *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
			prefix := []byte(awsNodeSealKeyID + ":")
			if len(params.CiphertextBlob) < len(prefix) || string(params.CiphertextBlob[:len(prefix)]) != string(prefix) {
				return nil, &kmstypes.InvalidCiphertextException{Message: aws.String("not sealed under this key")}
			}
			return &kms.DecryptOutput{Plaintext: params.CiphertextBlob[len(prefix):], KeyId: aws.String(awsNodeSealKeyID)}, nil
		},
	}
}

// awsNodeSealThrough builds the awskms node seal as resolveCloudNodeSeal
// does, over the real AWS KMS backend talking to client.
func awsNodeSealThrough(t *testing.T, cfg *config.Config, client awskms.KMSClient) (ResolvedNodeSeal, error) {
	t.Helper()
	metadata, err := storage.NewFile(filepath.Join(cfg.Datastore.Path, CloudNodeSealSubdir, string(seal.StrategyAWSKMS)))
	require.NoError(t, err)
	backendCfg, err := awsKMSNodeSealConfig(cfg, metadata, ownPresealRead(cfg, testLogger()))
	require.NoError(t, err)
	provider, err := awskms.NewBackendWithClient(backendCfg, client)
	require.NoError(t, err)
	return cloudNodeSealFromProvider(context.Background(), seal.StrategyAWSKMS, types.StoreAWSKMS, provider, metadata)
}

func awsKMSNodeSealTestConfig(t *testing.T) *config.Config {
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	cfg.Backends.AWSKMS = &config.AWSKMSConfig{Region: "us-east-1", CredentialSource: "instance"}
	return cfg
}

// TestOpenEmbeddedNode_AWSKMSBackendSealsTheNode proves the real AWS KMS
// backend seals the node's barrier on first boot and, through the key
// metadata the node seal keeps under the datastore path, finds the same CMK
// and unseals it unattended on the next boot.
func TestOpenEmbeddedNode_AWSKMSBackendSealsTheNode(t *testing.T) {
	cfg := awsKMSNodeSealTestConfig(t)
	createKeyCalls := 0
	for boot := 1; boot <= 2; boot++ {
		res, err := awsNodeSealThrough(t, cfg, awsNodeSealAccount(&createKeyCalls))
		require.NoError(t, err, "boot %d", boot)
		node, err := openEmbeddedNodeWithSeal(context.Background(),
			EmbeddedNodeOptions{Config: cfg, Logger: testLogger()}, res)
		require.NoError(t, err, "boot %d", boot)
		require.False(t, node.IsSealed(), "boot %d", boot)
		require.NoError(t, node.Close())
		require.NoError(t, res.Close())
	}
	require.Equal(t, 1, createKeyCalls, "the second boot must reuse the CMK the first created")
}

func TestCloudNodeSealFromProvider_ProvisioningFailureFailsClosed(t *testing.T) {
	cfg := awsKMSNodeSealTestConfig(t)
	unreachable := errors.New("no valid providers in chain")
	client := &awskms.MockKMSClient{
		CreateKeyFunc: func(_ context.Context, _ *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			return nil, unreachable
		},
	}

	res, err := awsNodeSealThrough(t, cfg, client)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.ErrorIs(t, err, unreachable)
	require.False(t, res.Enabled)
}

func TestAWSKMSNodeSealConfig_MapsBackendsAWSKMS(t *testing.T) {
	metadata := storage.NewMemory()
	cfg := &config.Config{Backends: config.BackendsConfig{AWSKMS: &config.AWSKMSConfig{
		Region:    "eu-west-1",
		Endpoint:  "https://kms.example.com",
		KeyID:     "alias/node-seal",
		AccessKey: "ignored-by-the-node-seal",

		CredentialSource: "instance",
	}}}

	got, err := awsKMSNodeSealConfig(cfg, metadata, ownPresealRead(cfg, testLogger()))
	require.NoError(t, err)
	require.NotNil(t, got.Credentials)
	require.Equal(t, &awskms.Config{
		Region:      "eu-west-1",
		Endpoint:    "https://kms.example.com",
		KeyID:       "alias/node-seal",
		KeyStorage:  metadata,
		CertStorage: metadata,
		Credentials: got.Credentials,
	}, got)
}

func TestBuildAWSKMSNodeSealBackend_RequiresBackendsAWSKMS(t *testing.T) {
	provider, err := buildAWSKMSNodeSealBackend(context.Background(), &config.Config{}, storage.NewMemory(), testLogger(), nil)
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.Nil(t, provider)
}

// TestBuildAWSKMSNodeSealBackend_RefusesAnInvalidBackendsAWSKMS proves a
// backends.awskms section the AWS KMS backend cannot be built from refuses
// the node seal with the backend's typed error and no provider.
func TestBuildAWSKMSNodeSealBackend_RefusesAnInvalidBackendsAWSKMS(t *testing.T) {
	tests := []struct {
		name   string
		awsCfg *config.AWSKMSConfig
		want   error
	}{
		{name: "missing region", awsCfg: &config.AWSKMSConfig{KeyID: awsNodeSealKeyID, CredentialSource: "instance"}, want: awskms.ErrInvalidConfig},
		{name: "malformed region", awsCfg: &config.AWSKMSConfig{Region: "not a region", KeyID: awsNodeSealKeyID, CredentialSource: "instance"}, want: awskms.ErrInvalidRegion},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := &config.Config{Backends: config.BackendsConfig{AWSKMS: tt.awsCfg}}

			provider, err := buildAWSKMSNodeSealBackend(context.Background(), cfg, storage.NewMemory(), testLogger(), ownPresealRead(cfg, testLogger()))
			require.ErrorIs(t, err, tt.want)
			require.Nil(t, provider)
		})
	}
}

// TestCloudNodeSeal_AWSKMSSignsWithThePresealedKey proves the start itself:
// the request that provisions the seal key is signed with the key of the
// pre-barrier store, with another in the environment, and a missing one sends
// no request and is named in the error.
func TestCloudNodeSeal_AWSKMSSignsWithThePresealedKey(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "environment-key")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "environment-secret")
	signed := make(chan string, 16)
	kmsEndpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		signed <- r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"AccessDeniedException"}`)
	}))
	t.Cleanup(kmsEndpoint.Close)
	cfg := cloudNodeSealConfig(t, seal.StrategyAWSKMS)
	cfg.Backends.AWSKMS = &config.AWSKMSConfig{
		Region: "us-east-1", Endpoint: kmsEndpoint.URL, CredentialSource: "preseal",
	}

	withPresealed(t, nil)
	_, err := resolveCloudNodeSeal(context.Background(), cfg, "awskms", testLogger(), ownPresealRead(cfg, testLogger()))
	require.ErrorContains(t, err, "platform/awskms-credential")
	require.Empty(t, signed)

	withPresealed(t, presealedCredentials(t))
	_, err = resolveCloudNodeSeal(context.Background(), cfg, "awskms", testLogger(), ownPresealRead(cfg, testLogger()))
	var nodeErr *NodeSealError
	require.ErrorAs(t, err, &nodeErr)
	require.NotEmpty(t, signed)
	for range len(signed) {
		require.Contains(t, <-signed, "Credential=preseal-key/")
	}
}
