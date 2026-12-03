package buildgates

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// coverageShards is the coverage job's shard count in ci.yml.
const coverageShards = 10

// TestCoverageRunsAsShardsThenOneThreshold pins the unit suite to package
// shards, each its own job with its own timeout, whose profiles one threshold
// job merges. make coverage in the Devcontainer job never finished on a
// GitHub-hosted runner, even at -p=1 (DS-8139, CA m2406(2)).
func TestCoverageRunsAsShardsThenOneThreshold(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	type step struct {
		Run  string `yaml:"run"`
		Uses string `yaml:"uses"`
	}
	var wf struct {
		Jobs map[string]struct {
			Needs    needsList `yaml:"needs"`
			Timeout  int       `yaml:"timeout-minutes"`
			Strategy struct {
				Matrix struct {
					Shard []int `yaml:"shard"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []step `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	has := func(steps []step, pred func(step) bool) bool {
		return slices.ContainsFunc(steps, pred)
	}

	if has(wf.Jobs["image"].Steps, func(s step) bool { return strings.Contains(s.Run, "make coverage") }) {
		t.Error("the image job still runs make coverage")
	}

	cov, ok := wf.Jobs["coverage"]
	if !ok {
		t.Fatal("ci.yml has no coverage job")
	}
	if len(cov.Strategy.Matrix.Shard) != coverageShards {
		t.Errorf("coverage job matrix shard = %v, want %d shards", cov.Strategy.Matrix.Shard, coverageShards)
	}
	if cov.Timeout <= 0 {
		t.Error("coverage job has no timeout-minutes of its own")
	}
	shardRun := fmt.Sprintf("SHARDS=%d", coverageShards)
	if !has(cov.Steps, func(s step) bool {
		return strings.Contains(s.Run, "make coverage-shard") &&
			strings.Contains(s.Run, "SHARD=${{ matrix.shard }}") && strings.Contains(s.Run, shardRun)
	}) {
		t.Errorf("coverage job does not run make coverage-shard SHARD=${{ matrix.shard }} %s", shardRun)
	}
	if !has(cov.Steps, func(s step) bool { return strings.HasPrefix(s.Uses, "actions/upload-artifact@") }) {
		t.Error("coverage job does not upload its profile")
	}

	thr, ok := wf.Jobs["coverage-threshold"]
	if !ok {
		t.Fatal("ci.yml has no coverage-threshold job")
	}
	if !slices.Contains(thr.Needs, "coverage") {
		t.Errorf("coverage-threshold needs %v, want coverage", thr.Needs)
	}
	if thr.Timeout <= 0 {
		t.Error("coverage-threshold job has no timeout-minutes")
	}
	if !has(thr.Steps, func(s step) bool { return strings.HasPrefix(s.Uses, "actions/download-artifact@") }) {
		t.Error("coverage-threshold job does not download the profiles")
	}
	if !has(thr.Steps, func(s step) bool { return strings.Contains(s.Run, "make coverage-merge") }) {
		t.Error("coverage-threshold job does not run make coverage-merge")
	}

	for _, j := range []string{"coverage", "coverage-threshold"} {
		if !slices.Contains(wf.Jobs[gateJob].Needs, j) {
			t.Errorf("CI Gate does not need %s", j)
		}
	}
}

// Coverage shard bounds (ruling 661(4)): a shard under -race outgrew the 90
// min job. With 10 shards a healthy one finishes in 16-28 min including the
// image build (#2183), so the job gets 60 min (a shard that lost its runner
// ran unbounded under 150) and the shard's go test bound is 30m, over ten times the
// slowest package (128s), so a hung binary dumps at about 48 min into the job,
// inside its 60 min bound; it was 45m, about twice the
// slowest: a hung package panics with its goroutine dump well inside the
// job's bound instead of the runner cancelling the job silently (shard 5/10
// ran 151 min under the old 135m bound).
const (
	coverageJobTimeoutMinutes = 100
	// The make coverage-shard step's own bound: the toolchain build takes up
	// to ~14 min, and a stalled step cut at 40 leaves the always() diagnostics
	// upload room inside the job's 60 (#2183 part 23).
	coverageShardStepTimeoutMinutes = 40
	coverageShardTestTimeout        = 30 * time.Minute
)

func TestCoverageShardTimeoutsArePinned(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Jobs map[string]struct {
			Timeout int `yaml:"timeout-minutes"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	if got := wf.Jobs["coverage"].Timeout; got != coverageJobTimeoutMinutes {
		t.Errorf("coverage job timeout-minutes = %d, want %d", got, coverageJobTimeoutMinutes)
	}

	got := makeLines(t, "--eval=print-coverage-shard-timeout: ; @echo $(COVERAGE_SHARD_TIMEOUT)", "print-coverage-shard-timeout")
	if len(got) != 1 {
		t.Fatalf("COVERAGE_SHARD_TIMEOUT = %q, want one duration", got)
	}
	bound, err := time.ParseDuration(got[0])
	if err != nil {
		t.Fatalf("COVERAGE_SHARD_TIMEOUT %q: %v", got[0], err)
	}
	if bound != coverageShardTestTimeout {
		t.Errorf("COVERAGE_SHARD_TIMEOUT = %s, want %s", bound, coverageShardTestTimeout)
	}
	if bound >= coverageJobTimeoutMinutes*time.Minute {
		t.Errorf("COVERAGE_SHARD_TIMEOUT %s is not under the coverage job's %d min", bound, coverageJobTimeoutMinutes)
	}

	makefile, err := os.ReadFile(repoRoot + "/Makefile")
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	if !strings.Contains(string(makefile), "$(GO) test $(TEST_FLAGS) -timeout $(COVERAGE_SHARD_TIMEOUT) -coverprofile=$(COVERAGE_DIR)/shard-$(SHARD).out") {
		t.Error("coverage-shard's go test does not run under -timeout $(COVERAGE_SHARD_TIMEOUT)")
	}
}

// TestHostedCoverageJobsBoundMemory guards the Codex P1 on #2042: the
// workflow-level IN_IMAGE_MEMORY is 24g for the bigdisk pool, and the
// coverage jobs on github.com's hosted runners (16 GB) must not inherit it,
// or in-toolchain-image.sh starts the container with --memory=24g. Each job
// sets its own bound on github.com and keeps the workflow value elsewhere:
// 12g for the coverage shards, whose heavy packages pressed an 8g cgroup to
// its limit in the #2183 repro (6.4 GiB peak, 3271 memory.max events), and
// 8g for coverage-threshold.
func TestHostedCoverageJobsBoundMemory(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Env  map[string]string `yaml:"env"`
		Jobs map[string]struct {
			Env map[string]string `yaml:"env"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	workflowExpr := strings.TrimSpace(wf.Env["IN_IMAGE_MEMORY"])
	workflowExpr = strings.TrimSuffix(strings.TrimPrefix(workflowExpr, "${{"), "}}")
	workflowExpr = strings.TrimSpace(workflowExpr)
	for name, hosted := range map[string]string{"coverage": "12g", "coverage-threshold": "8g"} {
		job, ok := wf.Jobs[name]
		if !ok {
			t.Fatalf("ci.yml has no %s job", name)
		}
		v, ok := job.Env["IN_IMAGE_MEMORY"]
		if !ok {
			t.Errorf("%s job does not set IN_IMAGE_MEMORY; it inherits the workflow's 24g on hosted runners", name)
			continue
		}
		if !strings.Contains(v, "github.server_url == 'https://github.com' && '"+hosted+"'") {
			t.Errorf("%s job IN_IMAGE_MEMORY = %q, want %s when github.server_url == 'https://github.com'", name, v, hosted)
		}
		if !strings.Contains(v, "env.IN_IMAGE_MEMORY") && (workflowExpr == "" || !strings.Contains(v, workflowExpr)) {
			t.Errorf("%s job IN_IMAGE_MEMORY = %q, want the workflow value (%q) off github.com", name, v, workflowExpr)
		}
	}
}

// inToolchainImage runs every CI stage in a disposable container that gets a
// copy of the checkout and is removed on exit.
const inToolchainImage = "../../scripts/in-toolchain-image.sh"

// TestCoverageShardProfileLeavesTheContainer pins the coverage shard's
// profile to a copy out of the toolchain container: in-toolchain-image.sh
// copies the checkout in and nothing back, so without IN_IMAGE_EXPORT the
// upload steps find no file (DS-8139, Codex P1).
func TestCoverageShardProfileLeavesTheContainer(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []struct {
				Run  string            `yaml:"run"`
				Uses string            `yaml:"uses"`
				Env  map[string]string `yaml:"env"`
				With map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	var export string
	var uploads []string
	for _, s := range wf.Jobs["coverage"].Steps {
		if strings.Contains(s.Run, "make coverage-shard") {
			export = s.Env["IN_IMAGE_EXPORT"]
		}
		// The profile upload; coverage-diag-* carries the shard log (#2183).
		if strings.HasPrefix(s.Uses, "actions/upload-artifact@") && strings.HasPrefix(s.With["name"], "coverage-shard-") {
			uploads = append(uploads, s.With["path"])
		}
	}
	// The extras entries (#2042) write no profile, so they export none.
	const profile = "build/coverage/shard-${{ matrix.shard }}.out"
	const want = "${{ !startsWith(matrix.shard, 'extras-') && format('build/coverage/shard-{0}.out', matrix.shard) || '' }}"
	if export != want {
		t.Errorf("make coverage-shard step IN_IMAGE_EXPORT = %q, want %q", export, want)
	}
	if len(uploads) == 0 {
		t.Error("coverage job has no upload step")
	}
	for _, p := range uploads {
		if p != profile {
			t.Errorf("upload path %q is not the exported %q", p, profile)
		}
	}

	script, err := os.ReadFile(inToolchainImage)
	if err != nil {
		t.Fatalf("read %s: %v", inToolchainImage, err)
	}
	text := string(script)
	start := strings.Index(text, `docker start -a "$name"`)
	cp := strings.Index(text, `docker cp "$name:/src/`)
	switch {
	case start < 0:
		t.Errorf("%s does not run docker start -a", inToolchainImage)
	case cp < 0:
		t.Errorf("%s never copies an IN_IMAGE_EXPORT path out with docker cp \"$name:/src/...", inToolchainImage)
	case cp < start:
		t.Errorf("%s copies the exports out before docker start -a", inToolchainImage)
	}
	if !strings.Contains(text, "IN_IMAGE_EXPORT") {
		t.Errorf("%s does not read IN_IMAGE_EXPORT", inToolchainImage)
	}
}

// TestCoverageShardLeavesItsLogAndResourceSamples pins the #2183 stall
// diagnostics: GitHub cuts a timed-out job's log at about 10,880 lines, so the
// make coverage-shard step tees its output and samples memory every 60 s into
// $RUNNER_TEMP, and an always() step uploads both files under a name outside
// coverage-threshold's coverage-shard-* download pattern.
func TestCoverageShardLeavesItsLogAndResourceSamples(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Jobs map[string]struct {
			TimeoutMinutes int `yaml:"timeout-minutes"`
			Steps          []struct {
				If             string            `yaml:"if"`
				TimeoutMinutes int               `yaml:"timeout-minutes"`
				Run            string            `yaml:"run"`
				Uses           string            `yaml:"uses"`
				With           map[string]string `yaml:"with"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	const logFile = "coverage-shard-${{ matrix.shard }}.log"
	const resFile = "coverage-shard-${{ matrix.shard }}.resources.log"
	var shardRun string
	var shardTimeout int
	var diag bool
	for _, s := range wf.Jobs["coverage"].Steps {
		if strings.Contains(s.Run, "make coverage-shard") {
			shardRun = s.Run
			shardTimeout = s.TimeoutMinutes
		}
		if strings.HasPrefix(s.Uses, "actions/upload-artifact@") && strings.HasPrefix(s.With["name"], "coverage-diag-") {
			diag = true
			if !strings.Contains(s.If, "always()") {
				t.Errorf("diagnostics upload if = %q, want always()", s.If)
			}
			for _, f := range []string{logFile, resFile} {
				if !strings.Contains(s.With["path"], "${{ runner.temp }}/"+f) {
					t.Errorf("diagnostics upload path %q lacks %s", s.With["path"], f)
				}
			}
			if s.With["if-no-files-found"] != "ignore" {
				t.Errorf("diagnostics upload if-no-files-found = %q, want ignore", s.With["if-no-files-found"])
			}
		}
	}
	for _, want := range []string{
		"set -o pipefail",
		`| tee "$log"`,
		`log="$RUNNER_TEMP/` + logFile + `"`,
		`res="$RUNNER_TEMP/` + resFile + `"`,
		"sleep 60",
		"memory.current",
		"memory.events",
		"free -m",
		`kill "$sampler"`,
	} {
		if !strings.Contains(shardRun, want) {
			t.Errorf("make coverage-shard step does not contain %q", want)
		}
	}
	if !diag {
		t.Error("coverage job has no coverage-diag-* upload step")
	}
	// A job-level timeout skips the always() upload, so the step's own bound
	// cuts a stalled shard first, leaving the upload room inside the job's.
	jobTimeout := wf.Jobs["coverage"].TimeoutMinutes
	if shardTimeout != coverageShardStepTimeoutMinutes {
		t.Errorf("make coverage-shard step timeout-minutes = %d, want %d", shardTimeout, coverageShardStepTimeoutMinutes)
	}
	if shardTimeout <= 0 || shardTimeout >= jobTimeout {
		t.Errorf("make coverage-shard step timeout-minutes = %d, want it below the job's %d", shardTimeout, jobTimeout)
	}
}

// makeLines runs make in the repository root and returns its output words.
func makeLines(t *testing.T, args ...string) []string {
	t.Helper()
	out, err := exec.Command("make", append([]string{"-s", "--no-print-directory", "-C", repoRoot}, args...)...).Output()
	if err != nil {
		t.Fatalf("make %v: %v", args, err)
	}
	return strings.Fields(string(out))
}

// TestCoverageTargetsRunOneTestBinary pins make coverage and make
// coverage-shard (what CI runs) to one test binary at a time under a 5GiB
// per-process GOMEMLIMIT: at -p=2 the pkg/fido2/authenticator binary was
// OOM-killed in the 8g swap-off container, at -p=1 it passed (#2042 Codex P1).
func TestCoverageTargetsRunOneTestBinary(t *testing.T) {
	data, err := os.ReadFile(repoRoot + "/Makefile")
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	lines := strings.Split(string(data), "\n")
	for _, target := range []string{"coverage", "coverage-shard", "coverage-extras"} {
		memLimit := target + ": export GOMEMLIMIT := 5GiB"
		if !slices.Contains(lines, memLimit) {
			t.Errorf("Makefile has no line %q", memLimit)
		}
		prefix := target + ": export GOFLAGS := "
		i := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, prefix) })
		if i < 0 {
			t.Errorf("Makefile has no %s GOFLAGS export", target)
			continue
		}
		if flags := strings.TrimSuffix(strings.TrimSpace(lines[i]), ")"); !strings.HasSuffix(flags, " -p=1") {
			t.Errorf("%s GOFLAGS = %q, want it to end with -p=1", target, lines[i])
		}
	}
}

// TestCoverageShardsPartitionTheUnitPackages proves the coverage shards are
// disjoint and together test every package make test's Go unit run covers.
func TestCoverageShardsPartitionTheUnitPackages(t *testing.T) {
	want := makeLines(t, "unit-test-pkgs")
	if len(want) == 0 {
		t.Fatal("make unit-test-pkgs printed no packages")
	}
	seen := map[string]int{}
	for i := 1; i <= coverageShards; i++ {
		pkgs := makeLines(t, "coverage-shard-pkgs", fmt.Sprintf("SHARD=%d", i), fmt.Sprintf("SHARDS=%d", coverageShards))
		if len(pkgs) == 0 {
			t.Errorf("shard %d/%d has no packages", i, coverageShards)
		}
		for _, p := range pkgs {
			if s, dup := seen[p]; dup {
				t.Errorf("package %s is in shard %d and shard %d", p, s, i)
			}
			seen[p] = i
		}
	}
	for _, p := range want {
		if _, ok := seen[p]; !ok {
			t.Errorf("package %s is in no shard", p)
		}
		delete(seen, p)
	}
	for p := range seen {
		t.Errorf("shard package %s is not in make unit-test-pkgs", p)
	}
}
