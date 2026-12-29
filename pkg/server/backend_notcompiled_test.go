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
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// twoMemberCluster is a cluster whose Raft transport key is enrolled on
// keyBackend.
func twoMemberCluster(keyBackend string) config.ClusterConfig {
	return config.ClusterConfig{
		Enabled:        true,
		NodeID:         1,
		RaftAddress:    "localhost:63001",
		Peers:          "1=localhost:63001,2=localhost:63002",
		RaftEnrollment: config.RaftEnrollmentConfig{KeyBackend: keyBackend},
	}
}

// TestConfiguredBackendNames checks each setting that can name a backend
// contributes its name on its own, with no other setting naming the same
// backend, and that a setting not in use contributes nothing.
func TestConfiguredBackendNames(t *testing.T) {
	tests := []struct {
		name string
		set  func(*config.Config)
		want []string
	}{
		{"nothing configured", func(*config.Config) {}, nil},
		{"software block", func(c *config.Config) { c.Backends.Software = &config.SoftwareConfig{Enabled: true} }, []string{"software"}},
		{"pkcs8 block", func(c *config.Config) { c.Backends.PKCS8 = &config.PKCS8Config{Enabled: true} }, []string{"pkcs8"}},
		{"tpm2 block", func(c *config.Config) { c.Backends.TPM2 = &config.TPM2Config{Enabled: true} }, []string{"tpm2"}},
		{"pkcs11 block", func(c *config.Config) { c.Backends.PKCS11 = &config.PKCS11Config{Enabled: true} }, []string{"pkcs11"}},
		{"awskms block", func(c *config.Config) { c.Backends.AWSKMS = &config.AWSKMSConfig{Enabled: true} }, []string{"awskms"}},
		{"gcpkms block", func(c *config.Config) { c.Backends.GCPKMS = &config.GCPKMSConfig{Enabled: true} }, []string{"gcpkms"}},
		{"azurekv block", func(c *config.Config) { c.Backends.AzureKV = &config.AzureKVConfig{Enabled: true} }, []string{"azurekv"}},
		{"vault block", func(c *config.Config) { c.Backends.Vault = &config.VaultConfig{Enabled: true} }, []string{"vault"}},
		{"frost block and its secret_backend", func(c *config.Config) {
			c.Backends.Frost = &config.FrostConfig{Enabled: true, SecretBackend: "vault"}
		}, []string{"vault", "frost"}},
		{"default_backend", func(c *config.Config) { c.Default = "awskms" }, []string{"awskms"}},
		{"credentials.seal_strategy", func(c *config.Config) { c.Credentials.SealStrategy = "gcpkms" }, []string{"gcpkms"}},
		{"barrier.strategy", func(c *config.Config) {
			c.Barrier.Enabled = true
			c.Barrier.Strategy = "azurekv"
		}, []string{"azurekv"}},
		{"cluster.raft_enrollment.key_backend", func(c *config.Config) { c.Cluster = twoMemberCluster("pkcs11") }, []string{"pkcs11"}},
		{"key_backend with the cluster disabled", func(c *config.Config) {
			c.Cluster = twoMemberCluster("pkcs11")
			c.Cluster.Enabled = false
		}, nil},
		{"key_backend with a single member", func(c *config.Config) {
			c.Cluster = twoMemberCluster("pkcs11")
			c.Cluster.Peers = "1=localhost:63001"
		}, nil},
		{"key_backend with raft_tls files", func(c *config.Config) {
			c.Cluster = twoMemberCluster("pkcs11")
			c.Cluster.RaftTLS = config.RaftTLSConfig{CACertFile: "ca.pem", CertFile: "cert.pem", KeyFile: "key.pem"}
		}, nil},
		{"key_backend with a malformed peer list", func(c *config.Config) {
			c.Cluster = twoMemberCluster("pkcs11")
			c.Cluster.Peers = "1=localhost:63001,2"
		}, nil},
		{"settings not in use", func(c *config.Config) {
			c.Backends = config.BackendsConfig{
				Software: &config.SoftwareConfig{},
				PKCS8:    &config.PKCS8Config{},
				TPM2:     &config.TPM2Config{},
				PKCS11:   &config.PKCS11Config{},
				AWSKMS:   &config.AWSKMSConfig{},
				GCPKMS:   &config.GCPKMSConfig{},
				AzureKV:  &config.AzureKVConfig{},
				Vault:    &config.VaultConfig{},
				Frost:    &config.FrostConfig{SecretBackend: "vault"},
			}
			c.Barrier.Strategy = "awskms"
		}, nil},
		{"barrier.strategy with a remote datastore", func(c *config.Config) {
			c.Datastore.Mode = "remote"
			c.Barrier.Enabled = true
			c.Barrier.Strategy = "awskms"
		}, nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := &config.Config{}
			tc.set(cfg)

			var got []string
			for _, name := range configuredBackendNames(cfg) {
				if name != "" {
					got = append(got, name)
				}
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// TestNew_RefusedConfigurationKeepsCryptoPolicy checks a configuration New
// refuses for a backend that is not compiled in leaves the process-wide
// weak-hash and legacy key-wrap policies and the metrics switch as they were,
// whichever of the two refusals stops it: a service already running in the
// process keeps its own.
func TestNew_RefusedConfigurationKeepsCryptoPolicy(t *testing.T) {
	weakHashes, legacyKeyWrap, collecting := types.AllowWeakHashes(), types.AllowLegacyKeyWrap(), metrics.IsEnabled()
	t.Cleanup(func() {
		if collecting {
			metrics.Enable()
		} else {
			metrics.Disable()
		}
		types.SetAllowWeakHashes(weakHashes)
		types.SetAllowLegacyKeyWrap(legacyKeyWrap)
	})

	refused := []struct {
		backend xkms.BackendType
		set     func(*config.Config)
		want    error
	}{
		{xkms.BackendPKCS11, func(c *config.Config) {
			c.Backends.PKCS11 = &config.PKCS11Config{Enabled: true, Library: "/nonexistent/lib.so", Token: "token"}
		}, ErrBackendNotCompiled},
		{xkms.BackendVault, func(c *config.Config) { c.Default = config.DefaultConfig(xkms.BackendVault) }, xkms.ErrFeatureNotCompiled},
	}
	for _, tc := range refused {
		// A build with this backend's tag does not refuse the configuration.
		if _, err := xkms.RequireBackend(tc.backend); err == nil {
			continue
		}
		for _, allow := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/running service allows=%t", tc.backend, allow), func(t *testing.T) {
				types.SetAllowWeakHashes(allow)
				types.SetAllowLegacyKeyWrap(allow)
				// FIPS mode ignores a request to allow, so there both policies
				// refuse before New in either direction, and must after it.
				want := allow && !types.FIPSMode()
				require.Equal(t, want, types.AllowWeakHashes())
				require.Equal(t, want, types.AllowLegacyKeyWrap())
				// New only ever turns the switch off, so it is on before.
				metrics.Enable()

				cfg := createMinimalConfig(t)
				tc.set(cfg)
				cfg.Crypto.AllowWeakHashes = !allow
				cfg.Crypto.AllowLegacyKeyWrap = !allow
				cfg.Metrics.Enabled = false

				_, err := newServerWithCleanup(t, cfg)
				require.ErrorIs(t, err, tc.want)
				assert.Equal(t, want, types.AllowWeakHashes(), "weak-hash policy")
				assert.Equal(t, want, types.AllowLegacyKeyWrap(), "legacy key-wrap policy")
				assert.True(t, metrics.IsEnabled(), "metrics switch")
			})
		}
	}
}
