package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lintJobsPass is one golangci-lint pass of `make lint`: the module
// directory it runs in and its --build-tags value ("" for none).
type lintJobsPass struct {
	dir  string
	tags string
}

// lintJobsMakeEnv is the environment for a nested make: the make that runs
// this test (test-buildgates) must not hand its flags to it.
func lintJobsMakeEnv(extra ...string) []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "MAKEFLAGS" || name == "MFLAGS" || name == "MAKELEVEL" || name == "MAKEOVERRIDES" {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// expectedLintPasses reads the pass list from the Makefile's own variables:
// every LINT_MODULES module (xkey under LINT_TAGS_xkey, web/desktop under no
// tags, any other under LINT_TAGS_root), then the root module under
// LINT_TAGS_root_backends and LINT_TAGS_root_raft, the six passes `make
// lint` ran one after another before LINT_JOBS.
func expectedLintPasses(t *testing.T) []lintJobsPass {
	t.Helper()
	probe := `lint-jobs-probe: ; @printf '%s\n' "$(LINT_MODULES)" "$(call go_tags,$(LINT_TAGS_root))" "$(call go_tags,$(LINT_TAGS_xkey))" "$(call go_tags,)" "$(call go_tags,$(LINT_TAGS_root_backends))" "$(call go_tags,$(LINT_TAGS_root_raft))"`
	cmd := exec.Command("make", "-s", "--no-print-directory", "--eval", probe, "lint-jobs-probe")
	cmd.Dir = repoRoot
	cmd.Env = lintJobsMakeEnv()
	// stdout only: whatever make writes to stderr while it parses the
	// Makefile is no line of the probe.
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make lint-jobs-probe: %v\n%s%s", err, out, stderr.String())
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != 6 {
		t.Fatalf("make lint-jobs-probe printed %d lines, want 6:\n%s", len(lines), out)
	}
	root, xkey, none, backends, raft := lines[1], lines[2], lines[3], lines[4], lines[5]
	if root == "" || xkey == "" || backends == "" || raft == "" {
		t.Fatalf("a lint tag set is empty: %q", lines)
	}
	var passes []lintJobsPass
	for _, m := range strings.Fields(lines[0]) {
		switch m {
		case "xkey":
			passes = append(passes, lintJobsPass{m, xkey})
		case "web/desktop":
			passes = append(passes, lintJobsPass{m, none})
		default:
			passes = append(passes, lintJobsPass{m, root})
		}
	}
	passes = append(passes, lintJobsPass{".", backends}, lintJobsPass{".", raft})
	if len(passes) != 6 {
		t.Fatalf("the Makefile variables give %d golangci-lint passes, want 6: %v", len(passes), passes)
	}
	return passes
}

// TestLintDryRunNamesEveryPassAtEveryJobs: `make -n lint` prints the same six
// golangci-lint commands, with the same --build-tags values, at LINT_JOBS=1
// and LINT_JOBS=3.
func TestLintDryRunNamesEveryPassAtEveryJobs(t *testing.T) {
	want := expectedLintPasses(t)
	for _, jobs := range []string{"1", "3"} {
		cmd := exec.Command("make", "-n", "-o", "actionlint", "lint", "LINT_JOBS="+jobs)
		cmd.Dir = repoRoot
		cmd.Env = lintJobsMakeEnv()
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("make -n lint LINT_JOBS=%s: %v\n%s", jobs, err, out)
		}
		dry := string(out)
		if n := strings.Count(dry, `"$GOLANGCI_LINT_BIN" run`); n != len(want) {
			t.Errorf("make -n lint LINT_JOBS=%s names %d golangci-lint runs, want %d", jobs, n, len(want))
		}
		for _, p := range want {
			if p.tags != "" && !strings.Contains(dry, "--build-tags "+p.tags+"'") {
				t.Errorf("make -n lint LINT_JOBS=%s has no pass in %s with --build-tags %s", jobs, p.dir, p.tags)
			}
		}
	}
}

// fakeGolangciLint puts a golangci-lint on PATH that records its directory
// and arguments in the returned log and exits 1 when its arguments contain
// failOn (never when failOn is empty).
func fakeGolangciLint(t *testing.T, failOn string) (pathEnv, logPath string) {
	t.Helper()
	bin := t.TempDir()
	logPath = filepath.Join(t.TempDir(), "calls.log")
	script := "#!/bin/sh\n" +
		"printf '%s|%s\\n' \"$PWD\" \"$*\" >> \"$FAKE_LINT_LOG\"\n" +
		"case \"$*\" in\n" +
		"'') ;;\n" +
		"*\"$FAKE_LINT_FAIL\"*) [ -n \"$FAKE_LINT_FAIL\" ] && { echo \"fake golangci-lint: failing $*\"; exit 1; } ;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(filepath.Join(bin, "golangci-lint"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), logPath
}

// runLint runs `make lint` (actionlint taken as done) with the fake
// golangci-lint and returns its output, the passes it ran, their arguments and make's error.
func runLint(t *testing.T, jobs, failOn string) (string, []lintJobsPass, []string, error) {
	t.Helper()
	pathEnv, logPath := fakeGolangciLint(t, failOn)
	cmd := exec.Command("make", "-o", "actionlint", "lint", "LINT_JOBS="+jobs, "LINT_CI=")
	cmd.Dir = repoRoot
	cmd.Env = lintJobsMakeEnv(pathEnv, "FAKE_LINT_LOG="+logPath, "FAKE_LINT_FAIL="+failOn)
	out, runErr := cmd.CombinedOutput()
	data, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("make lint LINT_JOBS=%s ran no golangci-lint: %v\n%s", jobs, err, out)
	}
	absRoot, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	var passes []lintJobsPass
	var args []string
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		dir, a, _ := strings.Cut(line, "|")
		rel, err := filepath.Rel(absRoot, dir)
		if err != nil {
			t.Fatal(err)
		}
		fields := strings.Fields(a)
		tags := ""
		if i := slices.Index(fields, "--build-tags"); i >= 0 && i+1 < len(fields) {
			tags = fields[i+1]
		}
		passes = append(passes, lintJobsPass{filepath.ToSlash(rel), tags})
		args = append(args, a)
	}
	return string(out), passes, args, runErr
}

func lintJobsPassKey(p lintJobsPass) string { return p.dir + "|" + p.tags }

// TestLintJobsRunsEveryPass: make lint runs the six passes main runs at
// LINT_JOBS=1 (in main's order) and at LINT_JOBS=3, and passes when every
// pass passes.
func TestLintJobsRunsEveryPass(t *testing.T) {
	want := expectedLintPasses(t)
	for _, jobs := range []string{"1", "3"} {
		out, got, args, runErr := runLint(t, jobs, "")
		if runErr != nil {
			t.Fatalf("make lint LINT_JOBS=%s with every pass passing: %v\n%s", jobs, runErr, out)
		}
		if jobs == "1" {
			if !slices.Equal(got, want) {
				t.Errorf("make lint LINT_JOBS=1 ran %v, want main's serial order %v", got, want)
			}
		} else {
			g := slices.Sorted(slices.Values(mapPasses(got)))
			w := slices.Sorted(slices.Values(mapPasses(want)))
			if !slices.Equal(g, w) {
				t.Errorf("make lint LINT_JOBS=%s ran %v, want %v", jobs, g, w)
			}
		}
		for _, a := range args {
			parallel := strings.Contains(a, "--allow-parallel-runners")
			if parallel != (jobs != "1") {
				t.Errorf("make lint LINT_JOBS=%s: golangci-lint %q: --allow-parallel-runners present=%v", jobs, a, parallel)
			}
		}
	}
}

func mapPasses(ps []lintJobsPass) []string {
	keys := make([]string, 0, len(ps))
	for _, p := range ps {
		keys = append(keys, lintJobsPassKey(p))
	}
	return keys
}

// TestLintJobsFailingPassFailsTarget: one failing pass (the raft tag set)
// fails make lint at LINT_JOBS=1 and 3, every other pass still runs, and the
// output names the failed pass.
func TestLintJobsFailingPassFailsTarget(t *testing.T) {
	want := expectedLintPasses(t)
	raft := want[len(want)-1].tags
	for _, jobs := range []string{"1", "3"} {
		out, got, _, runErr := runLint(t, jobs, raft)
		if runErr == nil {
			t.Fatalf("make lint LINT_JOBS=%s passed with the raft pass failing:\n%s", jobs, out)
		}
		if len(got) != len(want) {
			t.Errorf("make lint LINT_JOBS=%s ran %d passes with one failing, want all %d", jobs, len(got), len(want))
		}
		if !strings.Contains(out, "failed: golangci-lint (.) [tags: "+raft+"]") {
			t.Errorf("make lint LINT_JOBS=%s does not name the failed raft pass:\n%s", jobs, out)
		}
	}
}
