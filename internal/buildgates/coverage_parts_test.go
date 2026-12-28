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
