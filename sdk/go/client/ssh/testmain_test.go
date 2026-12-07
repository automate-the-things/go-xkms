package ssh

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/testtmp"
)

// TestMain points TMPDIR and GOTMPDIR at a short directory for the whole run,
// as the root module's packages do, so t.TempDir() stays short and unix
// socket paths fit in sun_path on runners with a deep TMPDIR or GOTMPDIR
// (#2248).
func TestMain(m *testing.M) { os.Exit(testtmp.Short(m.Run)) }
