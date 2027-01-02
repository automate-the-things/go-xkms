//go:build awskms || gcpkms || azurekv || vault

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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"maps"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// cloudFactoryConfig is what a cloud factory built from its settings map.
type cloudFactoryConfig struct {
	validate    func() error
	keyStorage  storage.Backend
	certStorage storage.Backend
}

// cloudFactoryCase is one cloud backend's entry in cloudFactoryCases.
type cloudFactoryCase struct {
	backend  BackendType
	settings map[string]interface{}
	secrets  []string // settings the test adds, each a sealed value
	build    func(settings map[string]interface{}) (cloudFactoryConfig, error)
}

// cloudFactoryCases holds the cloud backends this test binary was built with;
// each backend's tagged test file adds its own.
var cloudFactoryCases []cloudFactoryCase

// TestCloudFactories_ConfigPassesValidate proves the settings AutoInitialize
// hands each cloud factory give a configuration the backend's constructor
// accepts, that the factory uses the storages it was given, and that it refuses
// a storage entry that is not one.
func TestCloudFactories_ConfigPassesValidate(t *testing.T) {
	for _, tc := range cloudFactoryCases {
		tc.settings = maps.Clone(tc.settings)
		for _, key := range tc.secrets {
			tc.settings[key] = testSecret(t, "test-secret")
		}
		build := func(t *testing.T, config *AutoConfig) (map[string]interface{}, cloudFactoryConfig) {
			t.Helper()
			settings, err := resolveBackendConfig(config, tc.backend)
			require.NoError(t, err)
			cfg, err := tc.build(settings)
			require.NoError(t, err)
			require.NoError(t, cfg.validate())
			return settings, cfg
		}

		t.Run(string(tc.backend)+"/datastore", func(t *testing.T) {
			settings, cfg := build(t, &AutoConfig{
				Datastore:      storage.New(),
				BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: tc.settings},
			})
			require.Same(t, settings["key_storage"], cfg.keyStorage)
			require.Same(t, settings["cert_storage"], cfg.certStorage)
		})

		t.Run(string(tc.backend)+"/caller storage", func(t *testing.T) {
			keys, certs := storage.New(), storage.New()
			own := maps.Clone(tc.settings)
			own["key_storage"], own["cert_storage"] = keys, certs
			_, cfg := build(t, &AutoConfig{
				Datastore:      storage.New(),
				BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: own},
			})
			require.Same(t, keys, cfg.keyStorage)
			require.Same(t, certs, cfg.certStorage)
		})

		t.Run(string(tc.backend)+"/no datastore", func(t *testing.T) {
			build(t, &AutoConfig{
				BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: tc.settings},
			})
		})

		for _, key := range []string{"key_storage", "cert_storage"} {
			for name, value := range map[string]interface{}{"wrong type": "/var/lib/xkms", "nil": nil} {
				t.Run(string(tc.backend)+"/"+key+" "+name, func(t *testing.T) {
					own := maps.Clone(tc.settings)
					own[key] = value
					settings, err := resolveBackendConfig(&AutoConfig{
						Datastore:      storage.New(),
						BackendConfigs: map[BackendType]map[string]interface{}{tc.backend: own},
					}, tc.backend)
					require.NoError(t, err)
					factory, err := RequireBackend(tc.backend)
					require.NoError(t, err)
					kp, err := factory(settings)
					require.ErrorIs(t, err, ErrInvalidBackendConfigValue)
					require.ErrorContains(t, err, key)
					require.True(t, kp == nil, "the factory must return a nil KeyProvider, got %#v", kp)
				})
			}
		}
	}
}

// barePublicKeyProvider returns the bare public key where the software backend
// it wraps returns the private key, as the Vault backend does.
type barePublicKeyProvider struct {
	types.KeyProvider
}

func (p barePublicKeyProvider) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return barePublicKey(p.KeyProvider.GenerateKey(ctx, attrs))
}

func (p barePublicKeyProvider) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return barePublicKey(p.KeyProvider.GetKey(ctx, attrs))
}

func barePublicKey(key crypto.PrivateKey, err error) (crypto.PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	return key.(crypto.Signer).Public(), nil
}

// TestKeystore_ProviderReturnsBarePublicKey proves a keystore generates, reads
// back and signs with a key whose provider hands out only its public half.
func TestKeystore_ProviderReturnsBarePublicKey(t *testing.T) {
	ctx := context.Background()
	software, err := newSoftwareKeyProvider(map[string]interface{}{})
	require.NoError(t, err)
	ks, err := New(&BackendConfig{Backend: barePublicKeyProvider{software}, CertStorage: storage.New()})
	require.NoError(t, err)

	tests := []struct {
		name     string
		attrs    *types.KeyAttributes
		generate func(context.Context, *types.KeyAttributes) (crypto.PrivateKey, error)
		want     crypto.PublicKey
	}{
		{"RSA", &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048}}, ks.GenerateRSA, &rsa.PublicKey{}},
		{"ECDSA", &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}}, ks.GenerateECDSA, &ecdsa.PublicKey{}},
		{"Ed25519", &types.KeyAttributes{KeyAlgorithm: x509.Ed25519}, ks.GenerateEd25519, ed25519.PublicKey{}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.attrs.CN = "bare-" + tc.name
			tc.attrs.KeyType = types.KeyTypeSigning
			tc.attrs.StoreType = types.StoreSoftware
			tc.attrs.Hash = crypto.SHA256

			generated, err := tc.generate(ctx, tc.attrs)
			require.NoError(t, err)
			public := generated.(crypto.Signer).Public()
			require.IsType(t, tc.want, public)

			got, err := ks.GetKey(ctx, tc.attrs)
			require.NoError(t, err)
			require.Equal(t, public, got.(crypto.Signer).Public())

			message := []byte("signed by a key the provider keeps")
			digest := sha256.Sum256(message)
			for _, key := range []crypto.PrivateKey{generated, got} {
				switch pub := public.(type) {
				case *rsa.PublicKey:
					signature, err := key.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
					require.NoError(t, err)
					require.NoError(t, rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], signature))
				case *ecdsa.PublicKey:
					signature, err := key.(crypto.Signer).Sign(rand.Reader, digest[:], crypto.SHA256)
					require.NoError(t, err)
					require.True(t, ecdsa.VerifyASN1(pub, digest[:], signature))
				case ed25519.PublicKey:
					signature, err := key.(crypto.Signer).Sign(rand.Reader, message, crypto.Hash(0))
					require.NoError(t, err)
					require.True(t, ed25519.Verify(pub, message, signature))
				}
			}
		})
	}
}
