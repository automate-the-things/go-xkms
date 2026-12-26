//go:build !awskms && !azurekv && !gcpkms && !pkcs11 && !vault

package server

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// requireFeatureNotCompiled fails t unless err is the registry's typed
// refusal naming the backend and the build tag that compiles it in. For the
// four cloud backends the two are the same word.
func requireFeatureNotCompiled(t *testing.T, err error, name string) {
	t.Helper()
	require.ErrorIs(t, err, xkms.ErrFeatureNotCompiled)
	var notCompiled *xkms.FeatureNotCompiledError
	require.ErrorAs(t, err, &notCompiled)
	assert.Equal(t, name, notCompiled.Feature)
	assert.Equal(t, name, notCompiled.Tag)
}

// cloudStubs are the backends whose stub this build compiles, each with the
// block that configures it.
var cloudStubs = []struct {
	name      string
	configure func(b *config.BackendsConfig, enabled bool)
	init      func(*Server) error
}{
	{"awskms", func(b *config.BackendsConfig, on bool) {
		b.AWSKMS = &config.AWSKMSConfig{Enabled: on, Region: "us-east-1"}
	}, (*Server).initAWSKMSBackend},
	{"azurekv", func(b *config.BackendsConfig, on bool) {
		b.AzureKV = &config.AzureKVConfig{Enabled: on, VaultURL: "https://test.vault.azure.net"}
	}, (*Server).initAzureKVBackend},
	{"gcpkms", func(b *config.BackendsConfig, on bool) {
		b.GCPKMS = &config.GCPKMSConfig{Enabled: on, ProjectID: "test-project", Location: "us-east1", KeyRing: "test-ring"}
	}, (*Server).initGCPKMSBackend},
	{"vault", func(b *config.BackendsConfig, on bool) {
		b.Vault = &config.VaultConfig{Enabled: on, Address: "http://localhost:8200"}
	}, (*Server).initVaultBackend},
}

// TestBackendStubs_EnabledButNotCompiledStopsStart checks each stub returns
// the typed error naming the missing build tag when its backend is enabled,
// and nothing when its block is absent or disabled. The PKCS#11 stub has its
// own test (TestInitPKCS11BackendStub_RefusesEnabled).
func TestBackendStubs_EnabledButNotCompiledStopsStart(t *testing.T) {
	for _, tc := range cloudStubs {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			s := newMinimalServer(t, cfg)
			require.NoError(t, tc.init(s), "no block")

			tc.configure(&s.config.Backends, false)
			require.NoError(t, tc.init(s), "disabled block")

			tc.configure(&s.config.Backends, true)
			requireFeatureNotCompiled(t, tc.init(s), tc.name)
		})
	}
}

// TestNew_ConfiguredBackendNotCompiledStopsStart checks New refuses a
// configuration that uses a backend this binary was built without, whichever
// key names it, before it writes anything to the datastore.
func TestNew_ConfiguredBackendNotCompiledStopsStart(t *testing.T) {
	for _, tc := range cloudStubs {
		keys := []struct {
			key string
			set func(*config.Config)
		}{
			{"enabled block", func(c *config.Config) { tc.configure(&c.Backends, true) }},
			{"default_backend", func(c *config.Config) { c.Default = config.DefaultConfig(tc.name) }},
			// Config.Validate accepts a secret_backend only when its own block
			// is enabled too. The error names it, not frost, also in a build
			// without FROST.
			{"backends.frost.secret_backend", func(c *config.Config) {
				tc.configure(&c.Backends, true)
				c.Backends.Frost = &config.FrostConfig{Enabled: true, SecretBackend: tc.name}
			}},
			{"barrier.strategy", func(c *config.Config) {
				c.Barrier.Enabled = true
				c.Barrier.Strategy = tc.name
			}},
			{"credentials.seal_strategy", func(c *config.Config) { c.Credentials.SealStrategy = tc.name }},
		}
		for _, k := range keys {
			t.Run(tc.name+"/"+k.key, func(t *testing.T) {
				cfg := createMinimalConfig(t)
				k.set(cfg)
				require.NoError(t, cfg.Validate())

				_, err := newServerWithCleanup(t, cfg)
				requireFeatureNotCompiled(t, err, tc.name)

				entries, readErr := os.ReadDir(cfg.Datastore.Path)
				require.NoError(t, readErr)
				assert.Empty(t, entries, "nothing starts before the refusal")
			})
		}
	}

	t.Run("settings not in use do not stop start", func(t *testing.T) {
		xkms.Reset()
		defer xkms.Reset()

		cfg := createMinimalConfig(t)
		for _, tc := range cloudStubs {
			tc.configure(&cfg.Backends, false)
		}
		cfg.Backends.Frost = &config.FrostConfig{Enabled: false, SecretBackend: "vault"}
		cfg.Barrier.Enabled = false
		cfg.Barrier.Strategy = "awskms"

		_, err := newServerWithCleanup(t, cfg)
		require.NoError(t, err)
	})
}
