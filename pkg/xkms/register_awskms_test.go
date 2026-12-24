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

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

func init() {
	cloudFactoryCases = append(cloudFactoryCases, cloudFactoryCase{
		backend:  BackendAWSKMS,
		settings: map[string]interface{}{"region": "us-east-1"},
		build: func(settings map[string]interface{}) (cloudFactoryConfig, error) {
			cfg := awsKMSFactoryConfig(settings)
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

// TestAutoInitialize_AWSKMSSavesCertInSharedStore proves the same for a cloud
// backend: with the derived cert_storage and with one the caller gave, the
// certificate lands in the shared "certs/" view.
func TestAutoInitialize_AWSKMSSavesCertInSharedStore(t *testing.T) {
	settings := func() map[string]interface{} {
		return map[string]interface{}{
			"region":            "us-east-1",
			"access_key_id":     "test",
			"secret_access_key": "test",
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
