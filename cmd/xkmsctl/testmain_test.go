package main

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/testtmp"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// TestMain keeps t.TempDir() short so unix socket paths fit in sun_path
// on runners with a deep TMPDIR (#2248).
func TestMain(m *testing.M) {
	// The package's tests build plaintext clients for the loopback
	// defaults, the one use the mandatory-TLS opt-out exists for.
	if err := os.Setenv(transport.EnvAllowInsecureTransport, "true"); err != nil {
		panic(err)
	}
	os.Exit(testtmp.Short(m.Run))
}
