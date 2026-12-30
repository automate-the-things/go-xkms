//go:build !linux

package pkcs11

import (
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestOpen_UnsupportedPlatform: elsewhere than on Linux the package compiles
// and refuses to open a module, whatever the path.
func TestOpen_UnsupportedPlatform(t *testing.T) {
	for _, path := range []string{"/usr/lib/softhsm/libsofthsm2.so", "libsofthsm2.so", ""} {
		m, err := openModule(path)
		require.Nil(t, m)
		require.ErrorIs(t, err, ErrUnsupportedPlatform)
		var platform *PlatformError
		require.ErrorAs(t, err, &platform)
		require.Equal(t, runtime.GOOS, platform.GOOS)
	}
}
