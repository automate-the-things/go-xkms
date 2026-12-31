package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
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
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		// A parent make (make test-go GO_TEST_PKGS=...) hands its command-line
		// variables to the child make through MAKEFLAGS, not the plain
		// environment: drop them too, or the unset cases see the selection.
		// GO_BUILD_TAGS (ci-template's extra tag set) is appended by go_tags
		// to the tags make lists under, but not to the go list these tests
		// compare with: drop it so both sides list under the same tags.
		// RACE_TAGS changes the tags unit-test-pkgs lists under; batch.yml's
		// race job exports it.
		case "GO_TEST_PKGS", "GO_LINT_PKGS", "MAKEFLAGS", "MFLAGS", "MAKEOVERRIDES", "MAKELEVEL",
			"GO_BUILD_TAGS", "RACE_TAGS":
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
	return goListPkgsTagged(t, "", patterns...)
}

// goListPkgsTagged runs go list -e under the build tags on the patterns in
// the repository root.
func goListPkgsTagged(t *testing.T, tags string, patterns ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list", "-e", "-tags=" + tags}, patterns...)...)
	cmd.Dir = repoRoot
	cmd.Env = envWithoutGoTestPkgs()
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %s: %v", strings.Join(patterns, " "), err)
	}
	return nonEmptyLines(string(out))
}

// unitPkgsUnder is go list of UNIT_TEST_SCOPE under tags, less
// UNIT_TEST_EXCLUDE.
func unitPkgsUnder(t *testing.T, tags string) []string {
	t.Helper()
	exclude := unitTestExclude(t)
	var want []string
	for _, p := range goListPkgsTagged(t, tags, "./pkg/...", "./cmd/...", "./sdk/...") {
		if !exclude.MatchString(p) {
			want = append(want, p)
		}
	}
	return want
}

// TestUnitTestPkgsListUnderTheTestTags pins that discovery takes the tags the
// tests run with: pkg/kubernetes/tokensigner, whose every file carries the
// kubernetes tag, is listed under TEST_TAGS, and under batch.yml's RACE_TAGS
// the list is the one those tags build, the tags the race job runs it under
// (#3260, #3375).
func TestUnitTestPkgsListUnderTheTestTags(t *testing.T) {
	const tagged = "github.com/jeremyhahn/go-xkms/pkg/kubernetes/tokensigner"
	testTags := makefileAssignment(t, "TEST_TAGS")
	got := nonEmptyLines(runGoTestPkgsMake(t, "unit-test-pkgs"))
	if want := unitPkgsUnder(t, testTags); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("make unit-test-pkgs listed %d packages, want the %d of go list -tags=%q", len(got), len(want), testTags)
	}
	if !slices.Contains(got, tagged) {
		t.Fatalf("make unit-test-pkgs leaves out %s, which builds only under the kubernetes tag", tagged)
	}

	// batch.yml's race job lists with RACE_TAGS in the environment and runs
	// go test under the same RACE_TAGS: the list follows them.
	raceTags := batchRaceTags(t)
	got = nonEmptyLines(runGoTestPkgsMake(t, "unit-test-pkgs", "RACE_TAGS="+raceTags))
	if want := unitPkgsUnder(t, raceTags); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("make unit-test-pkgs RACE_TAGS=%q listed %d packages, want the %d of go list -tags=%q", raceTags, len(got), len(want), raceTags)
	}
}

// batchRaceTags is the RACE_TAGS batch.yml's race job runs go test under.
func batchRaceTags(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "batch.yml"))
	if err != nil {
		t.Fatalf("read batch.yml: %v", err)
	}
	m := regexp.MustCompile(`(?m)^\s+RACE_TAGS:\s*'([^']*)'`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("batch.yml sets no RACE_TAGS")
	}
	return string(m[1])
}

func TestGoTestPkgsUnsetListsEveryUnitPackage(t *testing.T) {
	exclude := unitTestExclude(t)
	var want []string
	for _, p := range goListPkgsTagged(t, makefileAssignment(t, "TEST_TAGS"), "./pkg/...", "./cmd/...", "./sdk/...") {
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

// kubernetesOnlyPkgs are the packages of the KMS v2 plugin and of the
// service-account token signer binary, whose files all carry the kubernetes
// build tag.
var kubernetesOnlyPkgs = []string{
	"github.com/jeremyhahn/go-xkms/pkg/kubernetes/kmsplugin",
	"github.com/jeremyhahn/go-xkms/cmd/xkms-kubernetes-kms",
	"github.com/jeremyhahn/go-xkms/cmd/xkms-kubernetes-signer",
}

// TestGoTestPkgsKubernetesUnitTestsRun asserts test-go, and through it the
// coverage lanes, lists and tests the unit packages with TEST_TAGS, which
// carries the kubernetes tag the KMS v2 plugin's packages need (#3452).
func TestGoTestPkgsKubernetesUnitTestsRun(t *testing.T) {
	if !slices.Contains(strings.Fields(makefileAssignment(t, "TEST_TAGS")), "kubernetes") {
		t.Fatal("Makefile TEST_TAGS has no kubernetes tag: the unit lanes skip the KMS v2 plugin's unit tests")
	}
	// make -n test-go would run the suite (its recipe names $(MAKE)): print
	// the list command test-go runs instead.
	const target = "print-unit-test-pkg-list"
	line := runGoTestPkgsMake(t, "--eval", target+": ; @echo '$(unit_test_pkg_list)'", target)
	// The list runs go list -e, directly or through scripts/unit-test-pkgs.sh,
	// which passes its flags to go list -e.
	if !strings.Contains(line, "go list -e") && !strings.Contains(line, "scripts/unit-test-pkgs.sh") {
		t.Fatalf("test-go's list command is neither go list -e nor scripts/unit-test-pkgs.sh: %s", line)
	}
	m := goTestTagsFlag.FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("test-go lists its packages with no -tags: %s", line)
	}
	tags := strings.FieldsFunc(m[1]+m[2]+m[3], func(r rune) bool { return r == ',' || r == ' ' })
	if !slices.Contains(tags, "kubernetes") {
		t.Errorf("test-go lists its packages with tags %q, without kubernetes: %s", tags, line)
	}
}

// TestUnitTestPkgsBuildWithBatchRaceTags asserts make unit-test-pkgs, under
// batch.yml's RACE_TAGS as that job runs it, lists no package batch.yml's race-full cannot build with its RACE_TAGS: that job
// passes the list to go test -tags="$RACE_TAGS", and a package whose files
// all need a tag RACE_TAGS lacks fails the whole job.
func TestUnitTestPkgsBuildWithBatchRaceTags(t *testing.T) {
	raceTags := batchRaceTags(t)
	tags := strings.Fields(raceTags)
	got := nonEmptyLines(runGoTestPkgsMake(t, "unit-test-pkgs", "RACE_TAGS="+raceTags))
	if !slices.Contains(tags, "kubernetes") {
		for _, pkg := range kubernetesOnlyPkgs {
			if slices.Contains(got, pkg) {
				t.Errorf("make unit-test-pkgs lists %s, which batch.yml's RACE_TAGS %v cannot build", pkg, tags)
			}
		}
	}
}

// TestUnitTestPkgsRaceJobRunsTheKubernetesPlugin asserts batch.yml's RACE_TAGS
// carry the kubernetes tag and that make unit-test-pkgs, under them, lists the
// KMS v2 plugin's packages, so the race job runs their tests (#3071).
func TestUnitTestPkgsRaceJobRunsTheKubernetesPlugin(t *testing.T) {
	raceTags := batchRaceTags(t)
	if !slices.Contains(strings.Fields(raceTags), "kubernetes") {
		t.Errorf("batch.yml's RACE_TAGS %q has no kubernetes tag", raceTags)
	}
	got := nonEmptyLines(runGoTestPkgsMake(t, "unit-test-pkgs", "RACE_TAGS="+raceTags))
	for _, pkg := range kubernetesOnlyPkgs {
		if !slices.Contains(got, pkg) {
			t.Errorf("make unit-test-pkgs RACE_TAGS=%q leaves out %s", raceTags, pkg)
		}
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
		if !slices.Contains(fields, pkg) {
			t.Errorf("make -n race GO_TEST_PKGS=%q does not name %s: %s", goTestPkgsPair, pkg, line)
		}
	}
	if slices.Contains(fields, "./...") {
		t.Errorf("make -n race GO_TEST_PKGS=%q still names ./...: %s", goTestPkgsPair, line)
	}
}

func TestGoTestPkgsUnsetRaceRunsEveryPackage(t *testing.T) {
	line := raceTestLine(t, runGoTestPkgsMake(t, "-n", "race"))
	if !slices.Contains(strings.Fields(line), "./...") {
		t.Errorf("make -n race (GO_TEST_PKGS unset) does not name ./...: %s", line)
	}
}

// makefileAssignment returns the value of the Makefile's "<name> :=" line.
func makefileAssignment(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, name+" :="); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("Makefile has no %s := line", name)
	return ""
}

// goListLines returns the printed lines of make -n output that list packages
// with go list, failing when there is none.
func goListLines(t *testing.T, target, out string) []string {
	t.Helper()
	var lines []string
	for _, l := range nonEmptyLines(out) {
		// scripts/unit-test-pkgs.sh runs go list -e on its arguments, so
		// its command line carries the patterns and tags go list takes.
		if strings.Contains(l, "go list -e") || strings.Contains(l, "scripts/unit-test-pkgs.sh") {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		t.Fatalf("make -n %s printed no go list -e line:\n%s", target, out)
	}
	return lines
}

// assertFullUnitScope fails unless every go list line of a make -n run lists
// UNIT_TEST_SCOPE and none names a package of the selection.
func assertFullUnitScope(t *testing.T, target, out string) {
	t.Helper()
	scope := strings.Fields(makefileAssignment(t, "UNIT_TEST_SCOPE"))
	for _, line := range goListLines(t, target, out) {
		fields := strings.Fields(line)
		for _, s := range scope {
			if !slices.Contains(fields, s) {
				t.Errorf("make -n %s GO_TEST_PKGS=%q does not list %s: %s", target, goTestPkgsPair, s, line)
			}
		}
		for _, pkg := range strings.Fields(goTestPkgsPair) {
			if slices.Contains(fields, pkg) {
				t.Errorf("make -n %s GO_TEST_PKGS=%q narrows its packages to the selection: %s", target, goTestPkgsPair, line)
			}
		}
	}
}

// coverageFloorCheck is the floor check's message, present in a make -n run
// that judges COVERAGE_THRESHOLD.
const coverageFloorCheck = `print "coverage below "`

// noRecursiveMake turns the $(MAKE) lines make -n executes into echoes.
const noRecursiveMake = "MAKE=echo make"

func TestGoTestPkgsCoverageJudgesTheFloorOnEveryPackage(t *testing.T) {
	// make -n still runs recipe lines naming $(MAKE); echoing them keeps the
	// suite from running while showing how coverage invokes it.
	out := runGoTestPkgsMake(t, "-n", "coverage", "GO_TEST_PKGS="+goTestPkgsPair, noRecursiveMake)
	if !strings.Contains(out, coverageFloorCheck) {
		t.Errorf("make -n coverage GO_TEST_PKGS=%q does not judge the COVERAGE_THRESHOLD floor:\n%s", goTestPkgsPair, out)
	}
	clearsSelection := false
	for _, l := range nonEmptyLines(out) {
		if fields := strings.Fields(l); slices.Contains(fields, "test") && slices.Contains(fields, "GO_TEST_PKGS=") {
			clearsSelection = true
		}
	}
	if !clearsSelection {
		t.Errorf("make -n coverage GO_TEST_PKGS=%q does not run make test with the selection cleared (GO_TEST_PKGS=):\n%s", goTestPkgsPair, out)
	}
}

func TestGoTestPkgsCoverageShardsAreNotNarrowed(t *testing.T) {
	assertFullUnitScope(t, "coverage-unit-shard",
		runGoTestPkgsMake(t, "-n", "coverage-unit-shard", "GO_TEST_PKGS="+goTestPkgsPair))
	out := runGoTestPkgsMake(t, "-n", "coverage-total", "GO_TEST_PKGS="+goTestPkgsPair, noRecursiveMake)
	if !strings.Contains(out, coverageFloorCheck) {
		t.Errorf("make -n coverage-total GO_TEST_PKGS=%q does not judge the COVERAGE_THRESHOLD floor", goTestPkgsPair)
	}
}

func TestGoTestPkgsLintLintsEveryModule(t *testing.T) {
	want := strings.Fields(makefileAssignment(t, "LINT_MODULES"))
	if len(want) < 2 {
		t.Fatalf("LINT_MODULES = %v, want the root and the other modules", want)
	}
	// A stub actionlint first on PATH records any call and fails: the dry
	// run must start no actionlint, whatever the runner has installed.
	stubDir := t.TempDir()
	called := filepath.Join(stubDir, "actionlint-called")
	stub := "#!/bin/sh\necho \"$@\" >> '" + called + "'\nexit 1\n"
	if err := os.WriteFile(filepath.Join(stubDir, "actionlint"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", stubDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	for _, sel := range []string{"GO_LINT_PKGS=", "GO_TEST_PKGS="} {
		// The actionlint recipe is one shell line naming $(MAKE), so make -n
		// runs all of it, version probe included, even with MAKE echoed:
		// -o actionlint keeps make from building that prerequisite at all.
		out := runGoTestPkgsMake(t, "-n", "-o", "actionlint", "lint", sel+goTestPkgsPair, noRecursiveMake)
		if calls, err := os.ReadFile(called); err == nil {
			t.Fatalf("make -n lint %s%q ran actionlint:\n%s", sel, goTestPkgsPair, calls)
		}
		// Each pass reaches scripts/run-passes.sh labelled
		// 'golangci-lint (<module>)', so every LINT_MODULES module must be
		// named there whatever the selection.
		for _, m := range want {
			if !strings.Contains(out, "'golangci-lint ("+m+")") {
				t.Errorf("make -n lint %s%q does not lint module %s, want every LINT_MODULES module %v", sel, goTestPkgsPair, m, want)
			}
		}
	}
}

func TestGoTestPkgsEmptySelectionIsAnError(t *testing.T) {
	// ./pkg/tpm2 is filtered out by UNIT_TEST_EXCLUDE, so the selection is empty.
	cmd := exec.Command("make", "--no-print-directory", "-C", repoRoot, "test-go",
		"GO_TEST_PKGS=./pkg/tpm2", "COVERAGE_DIR="+t.TempDir())
	cmd.Env = envWithoutGoTestPkgs()
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("make test-go with an empty selection succeeded:\n%s", out)
	}
	if !strings.Contains(string(out), "GO_TEST_PKGS selects no unit-test packages") {
		t.Errorf("make test-go with an empty selection failed without saying the selection is empty:\n%s", out)
	}
}
