package buildgates

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// CI splits three long jobs over matrix parts (#2837): the backend stub suite
// over package shards, the race run of the packages outside the coverage
// shards over two parts, and vet-integration over tag-combination shards.
// These tests run each part's own step script with the build commands
// replaced by recorders, so a shard no part runs, or one two parts run, fails.
// The Makefile side (each package or test in exactly one shard) is proven by
// scripts/ci/backend-stub-pkgs.test.sh and scripts/ci/race-shard.test.sh.

type partsWorkflow struct {
	Jobs map[string]struct {
		Strategy struct {
			Matrix struct {
				Part []string `yaml:"part"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			Name string            `yaml:"name"`
			Uses string            `yaml:"uses"`
			If   string            `yaml:"if"`
			With map[string]string `yaml:"with"`
			Run  string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func readPartsWorkflow(t *testing.T) partsWorkflow {
	t.Helper()
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf partsWorkflow
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

// stepRun returns the script of the job's one step of that name.
func (wf partsWorkflow) stepRun(t *testing.T, job, step string) string {
	t.Helper()
	for _, s := range wf.Jobs[job].Steps {
		if s.Name == step {
			return s.Run
		}
	}
	t.Fatalf("ci.yml: job %s has no step %q", job, step)
	return ""
}

func writeExecutable(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// runPart runs a step script as the runner does (bash -e) for one matrix part
// and returns the commands it handed to the toolchain image or to make.
func runPart(t *testing.T, script, partVar, part string) (string, error) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	writeExecutable(t, filepath.Join(dir, "scripts", "in-toolchain-image.sh"), "#!/bin/sh\nprintf '%s\\n' \"$2\" >>'"+log+"'\n")
	writeExecutable(t, filepath.Join(dir, "scripts", "ci-go-integrity.sh"), "#!/bin/sh\n")
	writeExecutable(t, filepath.Join(dir, "bin", "make"), "#!/bin/sh\necho \"make $*\" >>'"+log+"'\n")
	cmd := exec.Command("bash", "-e", "-c", script)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), partVar+"="+part, "PATH="+filepath.Join(dir, "bin")+":"+os.Getenv("PATH"),
		"TOOLCHAIN_IMAGE=img", "NODE_CI_IMAGE=node", "GO_BUILD_TAGS=", "RUNNER_TEMP="+dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%w: %s", err, out)
	}
	ran, err := os.ReadFile(log)
	return string(ran), err
}

// shardProblems reports how the shards the parts ran differ from 1..n of n,
// each once. runs maps a part to the commands it ran; re captures the shard
// and the shard count.
func shardProblems(runs map[string]string, re *regexp.Regexp, n int) []string {
	var got, want, problems []string
	for part, ran := range runs {
		for _, m := range re.FindAllStringSubmatch(ran, -1) {
			got = append(got, m[1]+"/"+m[2])
			if !strings.HasSuffix(part, "-"+m[1]) {
				problems = append(problems, fmt.Sprintf("part %s runs shard %s", part, m[1]))
			}
		}
	}
	for i := 1; i <= n; i++ {
		want = append(want, fmt.Sprintf("%d/%d", i, n))
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		problems = append(problems, fmt.Sprintf("the parts run shards %q, want %q", got, want))
	}
	return problems
}

const (
	ciStubShards = 4
	ciVetShards  = 4
)

var (
	stubShardRun = regexp.MustCompile(`make test-backend-stubs .*BACKEND_STUB_SHARD=(\S+) BACKEND_STUB_SHARDS=(\S+)`)
	vetShardRun  = regexp.MustCompile(`make vet-integration VET_SHARD=(\S+) VET_SHARDS=(\S+)`)
	raceRestRun  = regexp.MustCompile(`make coverage-race-rest .*RACE_REST_PART=(\S+)`)
)

func TestCoveragePartsRunEveryShardOnce(t *testing.T) {
	wf := readPartsWorkflow(t)
	script := wf.stepRun(t, "coverage", "make coverage (a unit shard, or the other lanes)")
	runs := map[string]string{}
	var raceParts []string
	for _, part := range wf.Jobs["coverage"].Strategy.Matrix.Part {
		ran, err := runPart(t, script, "PART", part)
		if err != nil {
			t.Fatalf("part %s: %v", part, err)
		}
		runs[part] += ran
		for _, m := range raceRestRun.FindAllStringSubmatch(ran, -1) {
			raceParts = append(raceParts, m[1])
		}
	}
	for _, p := range shardProblems(runs, stubShardRun, ciStubShards) {
		t.Errorf("ci.yml: coverage, backend stubs: %s", p)
	}
	slices.Sort(raceParts)
	if want := []string{"core-profile", "rest"}; !slices.Equal(raceParts, want) {
		t.Errorf("ci.yml: coverage runs make coverage-race-rest with RACE_REST_PART %q, want %q", raceParts, want)
	}
}

// make expands GO and COVERAGE_DIR into unquoted recipe text, so a fixture's
// directory reaches the recipe as the quoted expansion of an environment
// variable. The fixtures lie in a directory whose name holds a space, which
// fails where the path is split.
const (
	fixtureDirVar = "BUILDGATES_FIXTURE_DIR"
	fixtureDirRef = `"$$` + fixtureDirVar + `"`
	spacedDir     = "with space"
)

// runBackendStubs runs make test-backend-stubs over a module of one passing
// package, one without test files and, when failing, one failing package. It
// returns the output of the target and the log the target saved.
func runBackendStubs(t *testing.T, failing bool) (out, log string, err error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), spacedDir)
	files := map[string]string{
		"go.mod":            "module example.com/stubs\n\ngo 1.24\n",
		"good/good.go":      "package good\n\nfunc F() int { return 1 }\n",
		"good/good_test.go": "package good\n\nimport \"testing\"\n\nfunc TestGood(t *testing.T) { t.Log(\"quiet pass\", F()) }\n",
		"untested/u.go":     "package untested\n\nfunc F() int { return 1 }\n",
	}
	pkgs := "./good ./untested"
	if failing {
		pkgs += " ./bad"
		files["bad/bad.go"] = "package bad\n\nfunc F() int { return 1 }\n"
		files["bad/bad_test.go"] = "package bad\n\nimport \"testing\"\n\nfunc TestBad(t *testing.T) {\n" +
			"\tt.Run(\"sub\", func(t *testing.T) { t.Fatal(\"the reason it failed\", F()) })\n}\n"
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// TEST_FLAGS=-v leaves out -race and the tags, which this module does not
	// need; -o leaves out the scan of the clone that runs first, and CI= the
	// check of its tree.
	cmd := exec.Command("make", "--no-print-directory", "-C", repoRoot, "-o", "check-insecure-tls", "test-backend-stubs",
		"GO=go -C "+fixtureDirRef, "TEST_FLAGS=-v", "COVERAGE_DIR="+fixtureDirRef+"/coverage",
		"backend_stub_shard_pkg_list=echo "+pkgs)
	// GOFLAGS is the run's own: an inherited -run or -skip would leave out the
	// test that has to fail.
	cmd.Env = append(envWithoutGoTestPkgs(), "CI=", "GOFLAGS=-mod=readonly", fixtureDirVar+"="+dir)
	printed, err := cmd.CombinedOutput()
	saved, readErr := os.ReadFile(filepath.Join(dir, "coverage", "backend-stubs.log"))
	if readErr != nil {
		t.Fatalf("make test-backend-stubs saved no log: %v\n%s", readErr, printed)
	}
	return string(printed), string(saved), err
}

// TestBackendStubsPrintAFailingTestsMessage: a failed run shows which subtest
// failed and why, as its whole log, and still fails; a passing run prints the ok lines of its
// log and nothing else from it.
func TestBackendStubsPrintAFailingTestsMessage(t *testing.T) {
	const quiet = "quiet pass"
	out, log, err := runBackendStubs(t, true)
	if err == nil {
		t.Errorf("make test-backend-stubs passed with a failing test:\n%s", out)
	}
	// An empty log is part of every output, so the log is checked on its own first.
	failure := []string{"--- FAIL: TestBad/sub", "the reason it failed"}
	for _, want := range failure {
		if !strings.Contains(log, want) {
			t.Errorf("the log of make test-backend-stubs with a failing test does not hold %q:\n%s", want, log)
		}
	}
	if !strings.Contains(out, log) {
		t.Errorf("make test-backend-stubs with a failing test prints\n%swant its whole log\n%s", out, log)
	}
	for _, noise := range []string{quiet, "TestGood"} {
		if strings.Contains(log, noise) {
			t.Errorf("the log of make test-backend-stubs with a failing test holds %q of a passing test:\n%s", noise, log)
		}
	}
	for _, want := range append(failure, "ok  \texample.com/stubs/good", "failed with exit code 1") {
		if !strings.Contains(out, want) {
			t.Errorf("make test-backend-stubs with a failing test does not print %q:\n%s", want, out)
		}
	}
	out, log, err = runBackendStubs(t, false)
	if err != nil {
		t.Fatalf("make test-backend-stubs with passing tests: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ok  \texample.com/stubs/good") {
		t.Errorf("make test-backend-stubs does not print the passing package:\n%s", out)
	}
	const untested = "example.com/stubs/untested"
	if !strings.Contains(log, untested) {
		t.Errorf("the log of make test-backend-stubs does not name the package without tests:\n%s", log)
	}
	for _, noise := range []string{quiet, "TestGood", untested} {
		if strings.Contains(out, noise) {
			t.Errorf("make test-backend-stubs with passing tests prints %q:\n%s", noise, out)
		}
	}
}

// TestBackendStubsIgnoreInheritedGoFlags: a GOFLAGS that skips tests, set
// where these tests run, does not hide the failing one.
func TestBackendStubsIgnoreInheritedGoFlags(t *testing.T) {
	t.Setenv("GOFLAGS", "-skip=TestBad")
	out, _, err := runBackendStubs(t, true)
	if err == nil {
		t.Errorf("make test-backend-stubs passed with a failing test:\n%s", out)
	}
	if !strings.Contains(out, "--- FAIL: TestBad/sub") {
		t.Errorf("make test-backend-stubs left out the failing test:\n%s", out)
	}
}

// TestCoverageTotalTakesEveryStubProfile keeps one artifact per stub part and
// coverage-total's shard count equal to the number of parts.
func TestCoverageTotalTakesEveryStubProfile(t *testing.T) {
	wf := readPartsWorkflow(t)
	uploads := 0
	for _, s := range wf.Jobs["coverage"].Steps {
		if s.Name != "Upload the backend stub builds' coverprofile" {
			continue
		}
		uploads++
		if s.With["name"] != "coverage-${{ matrix.part }}" || s.With["path"] != "build/coverage/backend-${{ matrix.part }}.out" {
			t.Errorf("ci.yml: the stub profile is uploaded as %q from %q, want one artifact and file per part", s.With["name"], s.With["path"])
		}
	}
	if uploads != 1 {
		t.Errorf("ci.yml: coverage has %d stub profile upload steps, want 1", uploads)
	}
	downloads, retries := 0, 0
	for _, s := range wf.Jobs["coverage-total"].Steps {
		if strings.HasPrefix(s.Uses, "actions/download-artifact@") && s.With["pattern"] == "coverage-stubs-*" {
			// v1.86.3: a retry runs only after its forge's first try failed.
			if strings.Contains(s.If, "steps.dl_stubs_") && strings.Contains(s.If, ".outcome != 'success'") {
				retries++
			} else {
				downloads++
			}
			if s.With["merge-multiple"] != "true" || s.With["path"] != "build/coverage" {
				t.Errorf("ci.yml: %s: merge-multiple %q path %q, want true and build/coverage", s.Name, s.With["merge-multiple"], s.With["path"])
			}
		}
	}
	if downloads != 2 {
		t.Errorf("ci.yml: coverage-total downloads coverage-stubs-* in %d steps, want 2 (one per forge)", downloads)
	}
	if retries != 2 {
		t.Errorf("ci.yml: coverage-total retries the coverage-stubs-* download in %d steps, want 2 (one per forge)", retries)
	}
	total := wf.stepRun(t, "coverage-total", "make coverage-total (merge and the threshold)")
	for _, want := range []string{"COVERAGE_STUB_PROFILE=given", fmt.Sprintf("BACKEND_STUB_SHARDS=%d", ciStubShards)} {
		if !regexp.MustCompile(regexp.QuoteMeta(want) + `\b`).MatchString(total) {
			t.Errorf("ci.yml: make coverage-total does not pass %s: %s", want, total)
		}
	}
}

// runCoverageTotal runs make coverage-total on two prepared unit shards and
// two prepared stub profiles in a temporary directory, and returns its output
// and the merged profile ("" when none was written). args override the valid
// shard counts.
func runCoverageTotal(t *testing.T, args ...string) (out, merged string, err error) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), spacedDir)
	files := map[string]string{
		"shards/shard-1.pkgs": "example.com/a\n",
		"shards/shard-2.pkgs": "example.com/b\n",
	}
	for i, name := range []string{"shards/shard-1.out", "shards/shard-2.out", "backend-stubs-1.out", "backend-stubs-2.out"} {
		files[name] = "mode: atomic\n" + coverageTotalBlock(i)
	}
	for _, i := range []string{"1", "2"} {
		files["shards/all-"+i+".pkgs"] = "example.com/a\nexample.com/b\n"
	}
	for name, body := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// MAKE=echo make keeps the per-package report from running; CI= turns off
	// the check of the clone's own tree, which is not this test's subject.
	cmd := exec.Command("make", append([]string{"--no-print-directory", "-C", repoRoot, "coverage-total",
		"COVERAGE_DIR=" + fixtureDirRef, "COVERAGE_THRESHOLD=0", "COVERAGE_LANE_PROFILES=", noRecursiveMake,
		"COVERAGE_SHARDS=2", "COVERAGE_STUB_PROFILE=given", "BACKEND_STUB_SHARDS=2"}, args...)...)
	cmd.Env = append(envWithoutGoTestPkgs(), "CI=", fixtureDirVar+"="+dir)
	b, err := cmd.CombinedOutput()
	profile, readErr := os.ReadFile(filepath.Join(dir, "coverage.out"))
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	return string(b), string(profile), err
}

// coverageTotalBlock is the one coverage block of prepared profile i, on a
// line no other prepared profile names.
func coverageTotalBlock(i int) string {
	return fmt.Sprintf("github.com/jeremyhahn/go-xkms/pkg/correlation/correlation.go:%d.1,%d.2 1 1\n", 43+i, 43+i)
}

func TestCoverageTotalMergesEveryProfile(t *testing.T) {
	out, merged, err := runCoverageTotal(t)
	if err != nil {
		t.Fatalf("make coverage-total with valid shard counts: %v\n%s", err, out)
	}
	want := "mode: atomic\n"
	for i := range 4 {
		want += coverageTotalBlock(i)
	}
	if merged != want {
		t.Errorf("make coverage-total merged\n%swant\n%s", merged, want)
	}
}

// TestCoverageTotalRefusesABadShardCount: with a count that is not a positive
// number a merge loop runs over nothing, so the target must stop before it
// reads or writes a profile. The message is matched whole: a later check
// names the variable too. MARKER is a file the value's own command would
// create: the count is data, so no shell may run it.
func TestCoverageTotalRefusesABadShardCount(t *testing.T) {
	for _, name := range []string{"COVERAGE_SHARDS", "BACKEND_STUB_SHARDS"} {
		for _, value := range []string{"0", "x", "1x", "-1", "", "2'; touch MARKER; '", "2\"`touch MARKER`\""} {
			t.Run(name+"="+value, func(t *testing.T) {
				marker := filepath.Join(t.TempDir(), "marker")
				value := strings.ReplaceAll(value, "MARKER", marker)
				out, merged, err := runCoverageTotal(t, name+"="+value)
				if err == nil {
					t.Errorf("make coverage-total %s=%q succeeded:\n%s", name, value, out)
				}
				if want := name + "='" + value + "' is not a positive number"; !strings.Contains(out, want) {
					t.Errorf("make coverage-total %s=%q does not say %q:\n%s", name, value, want, out)
				}
				if merged != "" {
					t.Errorf("make coverage-total %s=%q wrote a merged profile:\n%s", name, value, merged)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Errorf("make coverage-total %s=%q ran the command in the value (stat of its marker file: %v)", name, value, err)
				}
			})
		}
	}
}

// TestCoverageTotalIgnoresTheStubCountWithoutStubProfiles: the count is not
// used unless COVERAGE_STUB_PROFILE=given.
func TestCoverageTotalIgnoresTheStubCountWithoutStubProfiles(t *testing.T) {
	out, merged, err := runCoverageTotal(t, "COVERAGE_STUB_PROFILE=", "BACKEND_STUB_SHARDS=0")
	if err != nil {
		t.Fatalf("make coverage-total without stub profiles: %v\n%s", err, out)
	}
	if want := "mode: atomic\n" + coverageTotalBlock(0) + coverageTotalBlock(1); merged != want {
		t.Errorf("make coverage-total merged\n%swant\n%s", merged, want)
	}
}

// TestCoverageTotalReadsTheStubSwitchAsData: a COVERAGE_STUB_PROFILE that is
// not exactly "given" merges the unit profiles alone, and a command in it is
// never run. The two values end a single-quoted and a double-quoted shell
// string, so each finds the expansion of the setting inside its own quotes.
func TestCoverageTotalReadsTheStubSwitchAsData(t *testing.T) {
	for _, value := range []string{"given'; touch MARKER; '", "given\"`touch MARKER`\""} {
		t.Run(value, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "marker")
			value := strings.ReplaceAll(value, "MARKER", marker)
			out, merged, err := runCoverageTotal(t, "COVERAGE_STUB_PROFILE="+value)
			if err != nil {
				t.Errorf("make coverage-total COVERAGE_STUB_PROFILE=%q: %v\n%s", value, err, out)
			}
			if want := "mode: atomic\n" + coverageTotalBlock(0) + coverageTotalBlock(1); merged != want {
				t.Errorf("make coverage-total COVERAGE_STUB_PROFILE=%q merged\n%swant\n%s", value, merged, want)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Errorf("make coverage-total COVERAGE_STUB_PROFILE=%q ran the command in the value (stat of its marker file: %v)", value, err)
			}
		})
	}
}

func TestStaticAnalysisPartsRunEveryVetShardOnce(t *testing.T) {
	wf := readPartsWorkflow(t)
	for _, step := range []string{"Static analysis (toolchain image)", "Static analysis (native)"} {
		script := wf.stepRun(t, "static-analysis", step)
		runs := map[string]string{}
		for _, part := range wf.Jobs["static-analysis"].Strategy.Matrix.Part {
			ran, err := runPart(t, script, "STATIC_PART", part)
			if err != nil {
				t.Fatalf("%s: part %s: %v", step, part, err)
			}
			runs[part] += ran
		}
		for _, p := range shardProblems(runs, vetShardRun, ciVetShards) {
			t.Errorf("ci.yml: %s: %s", step, p)
		}
		if ran, err := runPart(t, script, "STATIC_PART", fmt.Sprintf("vet-%d", ciVetShards+1)); err == nil {
			t.Errorf("ci.yml: %s: part vet-%d is accepted and runs %q", step, ciVetShards+1, ran)
		}
	}
}

func TestShardProblems_CanFail(t *testing.T) {
	run := func(n, of string) string { return "make vet-integration VET_SHARD=" + n + " VET_SHARDS=" + of + "\n" }
	for name, tc := range map[string]struct {
		runs map[string]string
		ok   bool
	}{
		"each once":       {map[string]string{"vet-1": run("1", "2"), "vet-2": run("2", "2"), "other": "make x\n"}, true},
		"one missing":     {map[string]string{"vet-1": run("1", "2")}, false},
		"one twice":       {map[string]string{"vet-1": run("1", "2") + run("1", "2"), "vet-2": run("2", "2")}, false},
		"old shard count": {map[string]string{"vet-1": run("1", "2"), "vet-2": run("2", "3")}, false},
		"parts swapped":   {map[string]string{"vet-1": run("2", "2"), "vet-2": run("1", "2")}, false},
	} {
		if p := shardProblems(tc.runs, vetShardRun, 2); (len(p) == 0) != tc.ok {
			t.Errorf("%s: problems %q, want none: %v", name, p, tc.ok)
		}
	}
}

// TestVetShardsPartitionTheTagCombinations runs scripts/vet-integration.sh
// with a go that records its -tags: the shards together vet the combinations
// the whole run vets, each once.
func TestVetShardsPartitionTheTagCombinations(t *testing.T) {
	bin := t.TempDir()
	writeExecutable(t, filepath.Join(bin, "go"), "#!/bin/sh\n[ \"$1 $2\" = 'vet -tags' ] || exit 1\nprintf '%s\\n' \"$3\" >>\"$VET_LOG\"\n")
	vet := func(env ...string) []string {
		t.Helper()
		log := filepath.Join(t.TempDir(), "log")
		cmd := exec.Command("sh", filepath.Join("scripts", "vet-integration.sh"))
		cmd.Dir = repoRoot
		cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"), "VET_LOG="+log)
		cmd.Env = append(cmd.Env, env...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("vet-integration.sh %q: %v\n%s", env, err, out)
		}
		data, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		return strings.Split(strings.TrimSpace(string(data)), "\n")
	}
	whole := vet("VET_SHARD=1", "VET_SHARDS=1")
	var parts []string
	for i := 1; i <= ciVetShards; i++ {
		parts = append(parts, vet(fmt.Sprintf("VET_SHARD=%d", i), fmt.Sprintf("VET_SHARDS=%d", ciVetShards))...)
	}
	slices.Sort(whole)
	slices.Sort(parts)
	if !slices.Equal(whole, parts) {
		t.Errorf("the %d vet shards vet %q, the whole run vets %q", ciVetShards, parts, whole)
	}
}
