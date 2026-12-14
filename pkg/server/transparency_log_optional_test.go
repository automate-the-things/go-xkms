package server

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
)

// TestServer_TransparencyLogOptionalIsAnExplicitOptOut checks that the
// transparency log fails closed for an unsupported CA key unless the
// operator sets ca.transparency-log-optional.
func TestServer_TransparencyLogOptionalIsAnExplicitOptOut(t *testing.T) {
	require.False(t, (&Server{}).transparencyLogOptional(), "no config: fail closed")
	require.False(t, (&Server{config: &config.Config{}}).transparencyLogOptional(), "no CA config: fail closed")
	require.False(t, (&Server{config: &config.Config{CA: &ca.MultiIdentityCAConfig{}}}).transparencyLogOptional(), "default: fail closed")
	require.True(t, (&Server{config: &config.Config{CA: &ca.MultiIdentityCAConfig{TransparencyLogOptional: true}}}).transparencyLogOptional())
}
