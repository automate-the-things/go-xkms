package config

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCryptoConfig_KeyRotationInterval(t *testing.T) {
	d := func(v time.Duration) *time.Duration { return &v }

	require.Equal(t, DefaultKeyRotationTick, CryptoConfig{}.KeyRotationInterval())
	require.Equal(t, 30*time.Second, CryptoConfig{KeyRotationTick: d(30 * time.Second)}.KeyRotationInterval())
	require.Zero(t, CryptoConfig{KeyRotationTick: d(0)}.KeyRotationInterval())
	require.Zero(t, CryptoConfig{KeyRotationTick: d(-time.Second)}.KeyRotationInterval())
}
