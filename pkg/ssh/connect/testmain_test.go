package connect

import (
	"os"
	"testing"

	"github.com/jeremyhahn/go-xkms/internal/testtmp"
)

// TestMain keeps t.TempDir() short so unix socket paths fit in sun_path
// on runners with a deep TMPDIR (#2248). TMPDIR itself is short too, so
// the agent session directory (os.MkdirTemp("", "xkms-ssh-agent-")) keeps
// its agent.sock within sun_path as well.
func TestMain(m *testing.M) { os.Exit(testtmp.Short(m.Run)) }
