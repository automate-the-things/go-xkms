//go:build !linux

package tpm

import (
	"errors"
	"runtime"
	"testing"
)

// TestOpen_UnsupportedPlatform opens the default path and a simulator socket
// off Linux: Open refuses both with a PlatformError naming the platform.
func TestOpen_UnsupportedPlatform(t *testing.T) {
	for _, path := range []string{"", "unix:/tmp/tpm.sock"} {
		p, err := Open(path)
		if p != nil {
			_ = p.Close()
			t.Fatalf("Open(%q) returned a provider", path)
		}
		var pe *PlatformError
		if !errors.As(err, &pe) || !errors.Is(err, ErrUnsupportedPlatform) || pe.GOOS != runtime.GOOS {
			t.Fatalf("Open(%q) = %v, want a PlatformError for %q", path, err, runtime.GOOS)
		}
	}
}
