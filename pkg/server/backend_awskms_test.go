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

package server

import (
	"context"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	backendpkg "github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/awskms"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestEnsureTLSServerCert_AWSAliasTaken requires startup to fail when another
// deployment takes the alias of the TLS key while this one makes its key, and
// the key this one made to be removed again: it could be found by nobody after
// a wipe (go-xkms#3061).
func TestEnsureTLSServerCert_AWSAliasTaken(t *testing.T) {
	var removed []string
	client := &awskms.MockKMSClient{
		GetPublicKeyFunc: func(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
			return nil, &awstypes.NotFoundException{Message: aws.String("no such key")}
		},
		DescribeKeyFunc: func(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
			return nil, &awstypes.NotFoundException{Message: aws.String("no such key")}
		},
		CreateKeyFunc: func(context.Context, *kms.CreateKeyInput, ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
			return &kms.CreateKeyOutput{KeyMetadata: &awstypes.KeyMetadata{KeyId: aws.String("made-here")}}, nil
		},
		CreateAliasFunc: func(context.Context, *kms.CreateAliasInput, ...func(*kms.Options)) (*kms.CreateAliasOutput, error) {
			return nil, &awstypes.AlreadyExistsException{Message: aws.String("alias exists")}
		},
		ScheduleKeyDeletionFunc: func(_ context.Context, in *kms.ScheduleKeyDeletionInput, _ ...func(*kms.Options)) (*kms.ScheduleKeyDeletionOutput, error) {
			removed = append(removed, aws.ToString(in.KeyId))
			return &kms.ScheduleKeyDeletionOutput{KeyId: in.KeyId}, nil
		},
	}
	provider, err := awskms.NewBackendWithClient(&awskms.Config{Region: "us-east-1", KeyStorage: storage.New(), CertStorage: storage.New()}, client)
	require.NoError(t, err)
	backend, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storage.New()})
	require.NoError(t, err)
	s, issuer := newRemoteKeyServer(t)
	s.config.CA.Identity[0].Keys[0].Custody = types.KeyCustodyModeLocal
	s.backends = map[string]xkms.Backend{string(types.StoreAWSKMS): backend}

	err = s.ensureTLSServerCert(issuer, types.StoreAWSKMS)
	var op *ErrTLSCertOp
	require.ErrorAs(t, err, &op)
	require.ErrorIs(t, err, backendpkg.ErrKeyAlreadyExists)
	require.Equal(t, []string{"made-here"}, removed)
	require.Nil(t, issuer.stored, "no certificate is published")
}

// TestAWSKMSBackendConfig_PassesValidate proves the configuration xkmsd builds
// from backends.awskms is one the backend's constructor accepts, with key
// metadata and the certificate storage Validate requires in separate
// namespaces of the shared storage.
func TestAWSKMSBackendConfig_PassesValidate(t *testing.T) {
	ctx := context.Background()
	s := newMinimalServer(t, &config.Config{})
	s.config.Backends.AWSKMS = &config.AWSKMSConfig{
		Enabled: true,
		Region:  "us-east-1",
	}
	shared := storage.New()
	s.setSharedStorage(shared)

	cfg, err := s.awsKMSBackendConfig()
	require.NoError(t, err)
	require.NoError(t, cfg.Validate())

	require.NoError(t, cfg.KeyStorage.Put(ctx, "id", []byte("key")))
	require.NoError(t, cfg.CertStorage.Put(ctx, "id", []byte("cert")))
	key, err := shared.Get(ctx, "awskms/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("key"), key)
	cert, err := shared.Get(ctx, "awskms-certs/id")
	require.NoError(t, err)
	assert.Equal(t, []byte("cert"), cert)
}

// TestInitAWSKMSBackend requires an enabled AWS KMS backend to come up from
// the server's own configuration. The backend refuses a configuration
// without key or certificate storage, so a storage the server does not pass
// stops xkmsd at start-up (go-xkms#3061).
func TestInitAWSKMSBackend(t *testing.T) {
	s := newMinimalServer(t, &config.Config{
		Backends: config.BackendsConfig{AWSKMS: &config.AWSKMSConfig{
			Enabled:  true,
			Region:   "us-east-1",
			Endpoint: "http://127.0.0.1:1",
		}},
	})
	openInMemoryDatastore(t, s)
	s.keyProviders = map[string]types.KeyProvider{}

	require.NoError(t, s.initAWSKMSBackend())
	require.Contains(t, s.keyProviders, "awskms")
}

// TestAWSKMSBackendConfig_MLDSAProbeKeys proves backends.awskms.mldsa_probe_keys
// reaches the backend, which probes the keys at start.
func TestAWSKMSBackendConfig_MLDSAProbeKeys(t *testing.T) {
	keys := []string{"alias/mldsa-65", "1234abcd-12ab-34cd-56ef-1234567890ab"}
	s := newMinimalServer(t, &config.Config{})
	s.config.Backends.AWSKMS = &config.AWSKMSConfig{
		Enabled:        true,
		Region:         "us-east-1",
		MLDSAProbeKeys: keys,
	}
	s.setSharedStorage(storage.New())

	cfg, err := s.awsKMSBackendConfig()
	require.NoError(t, err)
	assert.Equal(t, keys, cfg.MLDSAProbeKeys)
	require.NoError(t, cfg.Validate())
}
