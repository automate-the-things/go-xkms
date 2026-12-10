package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// goTestPkgsPair is the two-package GO_TEST_PKGS selection the tests hand make.
const goTestPkgsPair = "./pkg/xkms ./pkg/api/rest"

// envWithoutGoTestPkgs returns the process environment without GO_TEST_PKGS
// or GO_LINT_PKGS, so a caller's (or CI's) selection never leaks into the
// "unset" cases.
func envWithoutGoTestPkgs() []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "GO_TEST_PKGS=") || strings.HasPrefix(kv, "GO_LINT_PKGS=") {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// runGoTestPkgsMake runs make in the repository root with the given arguments
// and returns its standard output.
func runGoTestPkgsMake(t *testing.T, args ...string) string {
	t.Helper()
	cmd := exec.Command("make", append([]string{"--no-print-directory", "-C", repoRoot}, args...)...)
	cmd.Env = envWithoutGoTestPkgs()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make %s: %v\n%s", strings.Join(args, " "), err, out)
	}
	return string(out)
}

// nonEmptyLines splits out into its non-blank, trimmed lines.
func nonEmptyLines(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// unitTestExclude reads the Makefile's UNIT_TEST_EXCLUDE regex, with make's
// "$$" escape turned back into the "$" the shell's grep sees.
func unitTestExclude(t *testing.T) *regexp.Regexp {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, "UNIT_TEST_EXCLUDE :="); ok {
			re, err := regexp.Compile(strings.ReplaceAll(strings.TrimSpace(v), "$$", "$"))
			if err != nil {
				t.Fatalf("compile UNIT_TEST_EXCLUDE %q: %v", v, err)
			}
			return re
		}
	}
	t.Fatal("Makefile has no UNIT_TEST_EXCLUDE := line")
	return nil
}

// goListPkgs runs go list -e on the patterns in the repository root.
func goListPkgs(t *testing.T, patterns ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-e"}, patterns...)...)
	cmd.Dir = repoRoot
	cmd.Env = envWithoutGoTestPkgs()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s: %v", strings.Join(patterns, " "), err)
	}
	return nonEmptyLines(string(out))
}

func TestGoTestPkgsUnsetListsEveryUnitPackage(t *testing.T) {
	exclude := unitTestExclude(t)
	var want []string
	for _, p := range goListPkgs(t, "./pkg/...", "./cmd/...", "./sdk/...") {
		if !exclude.MatchString(p) {
			want = append(want, p)
		}
	}
	if len(want) == 0 {
		t.Fatal("go list found no unit-test packages")
	}
	got := nonEmptyLines(runGoTestPkgsMake(t, "unit-test-pkgs"))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("make unit-test-pkgs (GO_TEST_PKGS unset) listed %d packages, want the %d of go list filtered by UNIT_TEST_EXCLUDE", len(got), len(want))
	}
}

func TestGoTestPkgsSelectionListsExactlyThosePackages(t *testing.T) {
	want := goListPkgs(t, strings.Fields(goTestPkgsPair)...)
	if len(want) != 2 {
		t.Fatalf("go list %s gave %v, want two packages", goTestPkgsPair, want)
	}
	got := nonEmptyLines(runGoTestPkgsMake(t, "unit-test-pkgs", "GO_TEST_PKGS="+goTestPkgsPair))
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("make unit-test-pkgs GO_TEST_PKGS=%q = %v, want %v", goTestPkgsPair, got, want)
	}
}

// raceTestLine returns the go test -race line of make -n race's output.
func raceTestLine(t *testing.T, out string) string {
	t.Helper()
	for _, l := range nonEmptyLines(out) {
		if strings.Contains(l, "test -race") {
			return l
		}
	}
	t.Fatalf("make -n race printed no go test -race line:\n%s", out)
	return ""
}

func TestGoTestPkgsRaceRunsTheSelection(t *testing.T) {
	line := raceTestLine(t, runGoTestPkgsMake(t, "-n", "race", "GO_TEST_PKGS="+goTestPkgsPair))
	fields := strings.Fields(line)
	for _, pkg := range strings.Fields(goTestPkgsPair) {
		if !containsField(fields, pkg) {
			t.Errorf("make -n race GO_TEST_PKGS=%q does not name %s: %s", goTestPkgsPair, pkg, line)
		}
	}
	if containsField(fields, "./...") {
		t.Errorf("make -n race GO_TEST_PKGS=%q still names ./...: %s", goTestPkgsPair, line)
	}
}

func TestGoTestPkgsUnsetRaceRunsEveryPackage(t *testing.T) {
	line := raceTestLine(t, runGoTestPkgsMake(t, "-n", "race"))
	if !containsField(strings.Fields(line), "./...") {
		t.Errorf("make -n race (GO_TEST_PKGS unset) does not name ./...: %s", line)
	}
}

// containsField reports whether fields holds want exactly.
func containsField(fields []string, want string) bool {
	for _, f := range fields {
		if f == want {
			return true
		}
	}
	return false
}
