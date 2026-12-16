package testtmp

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// failingSocketDir is a directory name as long as the ones t.TempDir() makes
// for the tests that failed on the self-hosted race pool.
// os.MkdirTemp appends the random suffix t.TempDir() appends.
const failingSocketDir = "TestNewQRDBControlTransport_PlaintextBearerTLS_carries_the_token"

// TestShort_dir_name_is_short pins the length of the short directory: a
// pkg/api/unix test needs it at most 11 bytes ("/tmp/xk" plus 4).
func TestShort_dir_name_is_short(t *testing.T) {
	var dir string
	Short(func() int { dir = os.Getenv("TMPDIR"); return 0 })
	if filepath.Dir(dir) == filepath.Clean(shortRoot) && len(dir) > 11 {
		t.Fatalf("short directory %q is %d bytes, want at most 11", dir, len(dir))
	}
}

func TestShort_unix_socket_binds_under_a_deep_TMPDIR(t *testing.T) {
	deep := deepTempDir(t, deepTMPDIRPrefix, 80)
	t.Setenv("TMPDIR", deep)

	var short string
	var bindErr error
	code := Short(func() int {
		// The directory Short sets, read back from TMPDIR itself:
		// os.TempDir() ignores TMPDIR on Windows (it reads TMP and TEMP).
		short = os.Getenv("TMPDIR")
		dir, err := os.MkdirTemp(short, failingSocketDir)
		if err != nil {
			bindErr = err
			return 1
		}
		// Short removes its directory, but a fixture that escaped it must
		// not outlive the test either.
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		sock := filepath.Join(dir, "001", "xkms.sock")
		if err := os.MkdirAll(filepath.Dir(sock), 0o700); err != nil {
			bindErr = err
			return 1
		}
		ln, err := net.Listen("unix", sock)
		if err != nil {
			bindErr = err
			return 1
		}
		_ = ln.Close()
		return 0
	})

	if bindErr != nil {
		t.Fatalf("binding a unix socket under the run's TMPDIR %q: %v", short, bindErr)
	}
	if code != 0 {
		t.Fatalf("Short returned %d, want 0", code)
	}
	if got := os.Getenv("TMPDIR"); got != deep {
		t.Fatalf("TMPDIR after Short = %q, want %q restored", got, deep)
	}
	if short == deep {
		t.Fatalf("Short kept the deep TMPDIR %q for the run", deep)
	}
	if _, err := os.Stat(short); !os.IsNotExist(err) {
		t.Fatalf("short directory %q still exists after Short (stat err %v)", short, err)
	}
}

// t.TempDir() uses GOTMPDIR before TMPDIR, so a deep GOTMPDIR must not
// survive into the run either.
func TestShort_t_TempDir_is_short_under_a_deep_GOTMPDIR(t *testing.T) {
	deep := deepTempDir(t, deepGOTMPDIRPrefix, 90)
	t.Setenv("TMPDIR", deep)
	t.Setenv("GOTMPDIR", deep)

	var sock string
	Short(func() int {
		sock = filepath.Join(t.TempDir(), "x", "agent.sock")
		return 0
	})

	if len(sock) >= 104 {
		t.Fatalf("socket path %q is %d bytes, want under 104", sock, len(sock))
	}
	for _, name := range []string{"TMPDIR", "GOTMPDIR"} {
		if got := os.Getenv(name); got != deep {
			t.Fatalf("%s after Short = %q, want %q restored", name, got, deep)
		}
	}
}

func TestShort_returns_the_run_exit_code(t *testing.T) {
	if got := Short(func() int { return 3 }); got != 3 {
		t.Fatalf("Short returned %d, want 3", got)
	}
}

// The deep directories stand in for a CI runner's long work path.
var (
	deepTMPDIRPrefix   = "a-deep-runner-work-directory-like-home-runner-_work-_temp-" + strings.Repeat("x", 40)
	deepGOTMPDIRPrefix = "a-deep-runner-go-tmp-directory-like-home-runner-_work-_temp-gotmp-" + strings.Repeat("x", 40)
)

// deepTempDir makes a directory of at least minLen bytes under os.TempDir()
// for this test and removes it when the test ends.
func deepTempDir(t *testing.T, prefix string, minLen int) string {
	t.Helper()
	// MkdirTemp makes a fresh, uniquely named directory, so the cleanup
	// removes only what this test created, even beside a concurrent run.
	deep, err := os.MkdirTemp(os.TempDir(), prefix)
	if err != nil {
		t.Fatalf("creating deep directory: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(deep) })
	if len(deep) <= minLen {
		t.Fatalf("deep directory %q is only %d bytes", deep, len(deep))
	}
	return deep
}

// TestDeepTempDir_leaves_other_directories_alone: the deep fixture is the
// test's own, so a directory of the same name that another test binary (or
// anyone) made under os.TempDir() survives it, contents and all.
func TestDeepTempDir_leaves_other_directories_alone(t *testing.T) {
	t.Setenv("TMPDIR", t.TempDir())
	theirs := filepath.Join(os.TempDir(), deepTMPDIRPrefix)
	if err := os.MkdirAll(theirs, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	sentinel := filepath.Join(theirs, "keep")
	if err := os.WriteFile(sentinel, []byte("x"), 0o600); err != nil {
		t.Fatalf("write sentinel: %v", err)
	}

	var mine string
	t.Run("fixture", func(t *testing.T) {
		mine = deepTempDir(t, deepTMPDIRPrefix, 80)
	})

	if mine == theirs {
		t.Errorf("deepTempDir reused the existing directory %q", theirs)
	}
	if _, err := os.Stat(sentinel); err != nil {
		t.Errorf("deepTempDir's cleanup removed a file it did not create: %v", err)
	}
	if _, err := os.Stat(mine); !os.IsNotExist(err) {
		t.Errorf("deep fixture %q still exists after its test (stat err %v)", mine, err)
	}
}
