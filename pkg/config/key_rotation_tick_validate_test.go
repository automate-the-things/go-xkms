package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestConfigValidate_KeyRotationTick(t *testing.T) {
	base := func() *Config {
		return &Config{
			Datastore: DatastoreConfig{Path: t.TempDir()},
			Protocols: ProtocolsConfig{Unix: true},
			TLS:       TLSConfig{Enabled: true},
			Logging:   LoggingConfig{Level: "info", Format: "json"},
			Default:   "software",
			Backends:  BackendsConfig{Software: &SoftwareConfig{Enabled: true, Path: t.TempDir()}},
		}
	}
	withTick := func(v time.Duration) *Config {
		cfg := base()
		cfg.Crypto.KeyRotationTick = &v
		return cfg
	}

	require.NoError(t, base().Validate(), "unset tick")
	require.NoError(t, withTick(0).Validate(), "zero disables the rotator")
	require.NoError(t, withTick(30*time.Second).Validate(), "positive tick")

	err := withTick(-time.Second).Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "crypto.key_rotation_tick")
}
