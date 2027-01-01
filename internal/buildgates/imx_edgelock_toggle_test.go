package buildgates

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// imxEdgeLockToggle and imxEdgeLockTag are the Makefile toggle and the build
// tag of the i.MX EdgeLock backend.
const (
	imxEdgeLockToggle = "WITH_IMX_EDGELOCK"
	imxEdgeLockTag    = "imx_edgelock"
)

// imxEdgeLockRefusal is the text of the *xkms.FeatureNotCompiledError with
// which xkmsd refuses a configuration that names the backend.
const imxEdgeLockRefusal = `xkms: backend "imxedgelock" is not compiled into this binary; ` +
	`build with ` + imxEdgeLockToggle + `=1 (build tag "` + imxEdgeLockTag + `")`

// imxEdgeLockMake runs the one-recipe target that eval defines on top of the
// repository's Makefile, with args on the command line and without a toggle
// inherited from the environment, and returns its standard output.
func imxEdgeLockMake(t *testing.T, eval string, args ...string) string {
	t.Helper()
	target, _, _ := strings.Cut(eval, ":")
	cmd := exec.Command("make", append([]string{"-s", "--no-print-directory", "--eval", eval, target}, args...)...)
	cmd.Dir = repoRoot
	for _, kv := range lintJobsMakeEnv() {
		if !strings.HasPrefix(kv, "WITH_") {
			cmd.Env = append(cmd.Env, kv)
		}
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make %s %v: %v\n%s%s", target, args, err, out, stderr.String())
	}
	return string(out)
}

// imxEdgeLockMakeWords returns the words of the Makefile variable name.
func imxEdgeLockMakeWords(t *testing.T, name string, args ...string) []string {
	t.Helper()
	words := strings.Fields(imxEdgeLockMake(t, "imx-edgelock-probe: ; @echo $("+name+")", args...))
	if len(words) == 0 {
		t.Fatalf("the Makefile variable %s is empty", name)
	}
	return words
}

// TestIMXEdgeLockToggleOffByDefault proves no build carries the backend unless
// it asks for it: not the default one, not build-full, not a release.
func TestIMXEdgeLockToggleOffByDefault(t *testing.T) {
	if got := imxEdgeLockMakeWords(t, imxEdgeLockToggle); !slices.Equal(got, []string{"0"}) {
		t.Errorf("%s defaults to %v, want 0", imxEdgeLockToggle, got)
	}
	if got := imxEdgeLockMakeWords(t, "FEATURE_TOGGLES"); slices.Contains(got, imxEdgeLockToggle) {
		t.Errorf("FEATURE_TOGGLES %v carries %s, so build-full would turn it on", got, imxEdgeLockToggle)
	}
	for _, name := range []string{"BUILD_TAGS", "CLI_TAGS", "SERVER_BUILD_TAGS", "CLI_BUILD_TAGS"} {
		if got := imxEdgeLockMakeWords(t, name); slices.Contains(got, imxEdgeLockTag) {
			t.Errorf("%s %v carries %s by default", name, got, imxEdgeLockTag)
		}
	}
}

// TestIMXEdgeLockToggleAddsTag proves WITH_IMX_EDGELOCK=1 adds the tag, that
// xkmsd built that way refuses a configuration naming the backend, and that
// the tagged tests of the backend and the server pass.
func TestIMXEdgeLockToggleAddsTag(t *testing.T) {
	on := imxEdgeLockToggle + "=1"
	want := append(imxEdgeLockMakeWords(t, "BUILD_TAGS"), imxEdgeLockTag)
	if got := imxEdgeLockMakeWords(t, "BUILD_TAGS", on); !sameTagSet(got, want) {
		t.Fatalf("BUILD_TAGS with %s = %v, want %v", on, got, want)
	}

	// Every other feature is off, to keep the build short, and both parts build
	// with the same tags one after the other, so the second reuses the packages
	// the first compiled.
	args := []string{on}
	for _, toggle := range imxEdgeLockMakeWords(t, "FEATURE_TOGGLES") {
		args = append(args, toggle+"=0")
	}

	t.Run("xkmsd refuses the backend", func(t *testing.T) {
		bin := filepath.Join(t.TempDir(), "xkmsd")
		imxEdgeLockMake(t, "imx-edgelock-build: ; @CGO_ENABLED=1 $(GOBUILD) -o '"+bin+"' ./cmd/xkmsd", args...)
		if tags := binaryTags(t, bin); !slices.Contains(tags, imxEdgeLockTag) {
			t.Fatalf("xkmsd built with %s carries the tags %v, want %s among them", on, tags, imxEdgeLockTag)
		}

		dir := t.TempDir()
		cfg := writeCoreConfig(t, dir, freePort(t), "imxedgelock", "")
		out, err := runCoreInit(t, bin, cfg, dir)
		requireIMXEdgeLockRefusal(t, "xkmsd init", string(out), err)

		d := startCoreDaemon(t, bin, cfg, dir)
		if err := d.pause(newCoreWait(t), 0); !d.stopped {
			t.Fatalf("xkmsd naming imxedgelock did not exit: %v\n%s", err, d.logText())
		}
		requireIMXEdgeLockRefusal(t, "xkmsd", d.logText(), d.exitErr)

		for _, name := range []string{"data", "storage"} {
			if _, err := os.Stat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("the refused xkmsd left the %s directory: Stat error %v, want it absent", name, err)
			}
		}
	})

	t.Run("tagged tests pass", func(t *testing.T) {
		// -v names each test, so a pattern that matches none cannot pass.
		out := imxEdgeLockMake(t, "imx-edgelock-test: ; @CGO_ENABLED=1 $(GOTEST) -v -run IMXEdgeLock"+
			" ./pkg/backend/imxedgelock/... ./pkg/server/... 2>&1 || echo FAIL", args...)
		for _, name := range []string{
			"TestIMXEdgeLockNewWithoutDriverRefuses",
			"TestInitIMXEdgeLockBackend_RefusesNamedWithoutDriver",
			"TestNew_RefusesIMXEdgeLockBeforeStorage",
		} {
			if !strings.Contains(out, "--- PASS: "+name+" ") {
				t.Errorf("%s did not pass with the tag on", name)
			}
		}
		if t.Failed() || strings.Contains(out, "FAIL") {
			t.Fatalf("the tests under -tags %s failed:\n%s", imxEdgeLockTag, out)
		}
	})
}

// requireIMXEdgeLockRefusal requires a run of xkmsd to have ended with exit
// status 1 and the refusal of the backend as its error, without a panic.
func requireIMXEdgeLockRefusal(t *testing.T, what, out string, err error) {
	t.Helper()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 1 {
		t.Fatalf("%s naming imxedgelock: %v, want exit status 1\n%s", what, err, out)
	}
	if strings.Contains(out, "panic:") || strings.Contains(out, "goroutine ") {
		t.Fatalf("%s panicked on a configuration naming imxedgelock\n%s", what, out)
	}
	// Another error, such as one of the validation, can repeat the configured
	// default_backend, so the error itself must be the refusal. The daemon puts
	// the step that failed in front of it.
	for _, line := range strings.Split(out, "\n") {
		var entry struct {
			Level string `json:"level"`
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(line), &entry) != nil {
			continue // not a log line: init also prints text
		}
		if entry.Level == "ERROR" && strings.HasSuffix(entry.Error, imxEdgeLockRefusal) {
			t.Logf("%s: %s", what, line)
			return
		}
	}
	t.Fatalf("%s logs no error that ends in %q\n%s", what, imxEdgeLockRefusal, out)
}
