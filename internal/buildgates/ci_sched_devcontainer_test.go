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
	"time"

	"gopkg.in/yaml.v3"
)

// The #2240 customizations of ci.yml: scheduled and dispatched main runs
// share the bigdisk-docker pool with main's push runs, so the preflight
// schedule guard must count main's active push runs on every server, and
// coverage must not run after a failed build.
//
// Row #2261 (rulings 833-835): the Devcontainer `image` job, which ran
// lint, the go-xkms checks, gosec, build and coverage in one 240-minute job,
// is split into a hosted `lint` job, a hosted `image-build` job and a
// `coverage` job that needs image-build. Only coverage needs the 24 GB
// container (#2063), so only coverage takes the runner_docker routing.
const (
	preflightJob = "preflight"
	// splitLintJob, splitBuildJob and splitCoverageJob are the three jobs
	// #2261 split the old image job into. ci-template v1.86 names the
	// build job image again (image-build is retired), and all three take
	// the toolchain hand-over (v1.85.0) instead of needing ci-images.
	splitLintJob     = "lint"
	splitBuildJob    = "image"
	splitCoverageJob = "coverage"
	// devcontainerRunsOn is the v1.48 Docker-job runs-on (ruling 1024):
	// the preflight runner_docker output on github.com, so the job is
	// hosted unless the run overflows, and never self-hosted for a fork.
	devcontainerRunsOn = `${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner_docker) || 'bigdisk' }}`
	// splitQueueRunsOn is the lint and image runs-on: on github.com the
	// preflight runner_docker output in a merge_group run, and ubuntu-latest
	// on every other event, whatever the hosted pool's load.
	splitQueueRunsOn = `${{ github.server_url == 'https://github.com' && (github.event_name == 'merge_group' && fromJSON(needs.preflight.outputs.runner_docker) || 'ubuntu-latest') || 'bigdisk' }}`
	buildStepID      = "build"
	// scheduleBranch opens the guard's chain of branches for a schedule run.
	scheduleBranch = `elif [ "$EVENT" != schedule ]; then`
)

// splitJob is the part of a ci.yml job the image split tests read.
type splitJob struct {
	RunsOn         string      `yaml:"runs-on"`
	Needs          needsList   `yaml:"needs"`
	If             string      `yaml:"if"`
	TimeoutMinutes int         `yaml:"timeout-minutes"`
	Steps          []splitStep `yaml:"steps"`
}

type splitStep struct {
	Name string `yaml:"name"`
	ID   string `yaml:"id"`
	If   string `yaml:"if"`
	Run  string `yaml:"run"`
	// TimeoutMinutes is 0 on a step without a limit of its own.
	TimeoutMinutes int `yaml:"timeout-minutes"`
}

func readSplitJobs(t *testing.T) map[string]splitJob {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Jobs map[string]splitJob `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	return wf.Jobs
}

// stepRunning returns the index of the first step of j whose run contains
// s, or -1.
func stepRunning(j splitJob, s string) int {
	return slices.IndexFunc(j.Steps, func(st splitStep) bool { return strings.Contains(st.Run, s) })
}

func readDigestWorkflow(t *testing.T) digestWorkflow {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf digestWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	return wf
}

func TestCIImageJobSplit(t *testing.T) {
	jobs := readSplitJobs(t)
	// v1.85.0 retired ci-images (the toolchain job hands the image over)
	// and v1.86 retired image-build (the build job is image again).
	for _, retired := range []string{"ci-images", "image-build"} {
		if _, ok := jobs[retired]; ok {
			t.Errorf("ci.yml still has the retired %s job: the split is %s, %s and %s on the toolchain hand-over", retired, splitLintJob, splitBuildJob, splitCoverageJob)
		}
	}
	for _, name := range []string{splitLintJob, splitBuildJob, splitCoverageJob} {
		j, ok := jobs[name]
		if !ok {
			t.Fatalf("ci.yml has no %s job", name)
		}
		for _, need := range []string{preflightJob, "toolchain"} {
			if !slices.Contains(j.Needs, need) {
				t.Errorf("%s does not need %s", name, need)
			}
		}
		if slices.Contains(j.Needs, "ci-images") {
			t.Errorf("%s still needs the retired ci-images job", name)
		}
	}
}

const (
	// hostedRunner is the GitHub-hosted default label.
	hostedRunner = "ubuntu-latest"
	// queueList and queueDockerList are the merge queue units' runs-on lists.
	queueList       = `["self-hosted","linux","x64","bigdisk","merge-queue"]`
	queueDockerList = `["self-hosted","linux","x64","bigdisk-docker","merge-queue"]`
)

// ciEvents are the events a routing test tries: every trigger of ci.yml, and
// the ones a later trigger could add.
var ciEvents = []string{"merge_group", "pull_request", "pull_request_target", "push", "schedule", "workflow_dispatch"}

// runsOnValue evaluates a runs-on expression; an unknown context fails.
func runsOnValue(t *testing.T, expr string, ctx map[string]any) string {
	t.Helper()
	if !strings.HasPrefix(expr, "${{") {
		return expr
	}
	v, err := pushEval(expr, ctx)
	if err != nil {
		t.Fatalf("runs-on %q: %v", expr, err)
	}
	return pushString(v)
}

// TestCISmallJobsPlacement: gitleaks and queue-sweep are hosted for every event,
// repository, pool and CI_LIGHT_RUNNER value, and ci-gate takes preflight's pick
// whatever they hold (v1.95.0: only preflight may take the unit that variable
// names; TestCIPreflightPlacement covers it).
func TestCISmallJobsPlacement(t *testing.T) {
	jobs := readSplitJobs(t)
	const own = `["self-hosted","linux","x64","bigdisk"]`
	for _, tc := range []struct{ name, runsOn, picked string }{
		{"gitleaks", "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}", hostedRunner},
		{"queue-sweep", hostedRunner, hostedRunner},
		{"ci-gate", "${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner || '\"ubuntu-latest\"') || 'ci-gate' }}", own},
	} {
		j, ok := jobs[tc.name]
		if !ok {
			t.Errorf("ci.yml has no %s job", tc.name)
			continue
		}
		if j.RunsOn != tc.runsOn {
			t.Errorf("%s runs-on = %q, want %q", tc.name, j.RunsOn, tc.runsOn)
		}
		for _, event := range ciEvents {
			for _, head := range []string{"o/r", "fork/r", ""} {
				for _, pool := range []string{"", "balanced", "hosted", "self-hosted"} {
					for _, light := range []string{"", "light", "bigdisk", "bigdisk-docker", "release"} {
						for pick, want := range map[string]string{hostedRunner: hostedRunner, own: tc.picked} {
							got := runsOnValue(t, j.RunsOn, map[string]any{
								"github.server_url": "https://github.com",
								"github.repository": "o/r",
								"github.event_name": event,
								"github.ref":        "refs/heads/main",
								"github.event.pull_request.head.repo.full_name": head,
								"github.run_attempt":                            float64(1),
								"vars.CI_RUNNER_POOL":                           pool,
								"vars.CI_LIGHT_RUNNER":                          light,
								"needs.preflight.outputs.runner":                pick,
							})
							if got != want {
								t.Errorf("%s on %s (head %q) with CI_RUNNER_POOL=%q, CI_LIGHT_RUNNER=%q and preflight's pick %q runs on %q, want %q",
									tc.name, event, head, pool, light, pick, got, want)
							}
						}
					}
				}
			}
		}
	}
}

// TestCIQueueRunnerJobs: gitleaks and queue-sweep, which have no overflow, are
// hosted on every event whatever CI_QUEUE_RUNNER_LABEL holds (v1.89.1). lint
// and image, which follow preflight's pick, never take a merge queue runner:
// a merge_group run is hosted (v1.94.0). The selector script is run to get the
// pick; preflight's own placement is TestCIPreflightPlacement's.
func TestCIQueueRunnerJobs(t *testing.T) {
	jobs := readSplitJobs(t)
	for name, want := range map[string]string{
		"queue-sweep": hostedRunner,
		"gitleaks":    "${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'batch' }}",
	} {
		j, ok := jobs[name]
		if !ok {
			t.Errorf("ci.yml has no %s job", name)
			continue
		}
		if j.RunsOn != want {
			t.Errorf("%s runs-on = %q, want %q", name, j.RunsOn, want)
		}
		for _, event := range ciEvents {
			for _, label := range []string{"", "merge-queue", "other-label"} {
				got := runsOnValue(t, j.RunsOn, map[string]any{
					"github.server_url":          "https://github.com",
					"github.event_name":          event,
					"vars.CI_QUEUE_RUNNER_LABEL": label,
				})
				if got != hostedRunner {
					t.Errorf("%s on %s with label %q runs on %q, want %q", name, event, label, got, hostedRunner)
				}
			}
		}
	}

	script := runnerSelectScript(t)
	queue := "refs/heads/gh-readonly-queue/main/pr-1-" + strings.Repeat("0123456789", 4)
	for _, tc := range []struct{ event, ref, label, want string }{
		{"merge_group", queue, "merge-queue", hostedRunner},
		{"merge_group", queue, "", hostedRunner},
		{"pull_request", "refs/pull/1/merge", "merge-queue", hostedRunner},
		{"push", "refs/heads/main", "merge-queue", hostedRunner},
		{"schedule", "refs/heads/main", "merge-queue", hostedRunner},
		{"workflow_dispatch", "refs/heads/main", "merge-queue", hostedRunner},
	} {
		out, _, log := runRunnerSelectJobs(t, script, "false", tc.event, tc.ref, nil, 0, "QL="+tc.label)
		docker := ""
		for _, l := range strings.Split(out, "\n") {
			if v, ok := strings.CutPrefix(l, "runner_docker="); ok {
				docker = strings.Trim(v, `"`)
			}
		}
		if docker == "" {
			t.Fatalf("%s: the selector gave no runner_docker:\n%s", tc.event, log)
		}
		for _, name := range []string{splitLintJob, splitBuildJob} {
			got := runsOnValue(t, jobs[name].RunsOn, map[string]any{
				"github.server_url":                     "https://github.com",
				"github.event_name":                     tc.event,
				"needs.preflight.outputs.runner_docker": docker,
			})
			if got != tc.want {
				t.Errorf("%s on %s with label %q runs on %q, want %q", name, tc.event, tc.label, got, tc.want)
			}
		}
	}
}

// runnerSelectScript is the selector step's script; the test is skipped where
// a tool the script needs is missing.
func runnerSelectScript(t *testing.T) string {
	t.Helper()
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed: the selector script needs it", tool)
		}
	}
	for _, s := range readDigestWorkflow(t).Jobs[preflightJob].Steps {
		if s.ID == runnerSelectStep {
			return s.Run
		}
	}
	t.Fatalf("%s has no step with id: %s", preflightJob, runnerSelectStep)
	return ""
}

func TestCIImageSplitRouting(t *testing.T) {
	jobs := readSplitJobs(t)
	for _, name := range []string{splitLintJob, splitBuildJob} {
		j := jobs[name]
		if j.RunsOn != splitQueueRunsOn {
			t.Errorf("%s runs-on = %q, want %q", name, j.RunsOn, splitQueueRunsOn)
		}
		// A self-hosted runner_docker reaches the job in merge_group only.
		for _, event := range ciEvents {
			for _, docker := range []string{hostedRunner, queueDockerList} {
				want := hostedRunner
				if event == "merge_group" {
					want = docker
				}
				got := runsOnValue(t, j.RunsOn, map[string]any{
					"github.server_url":                     "https://github.com",
					"github.event_name":                     event,
					"needs.preflight.outputs.runner_docker": docker,
				})
				if got != want {
					t.Errorf("%s on %s with runner_docker %s runs on %q, want %q", name, event, docker, got, want)
				}
			}
		}
		for _, label := range []string{"self-hosted", "bigdisk-docker"} {
			if strings.Contains(j.RunsOn, label) {
				t.Errorf("%s runs-on names %q: only preflight's runner_docker may choose a pool", name, label)
			}
		}
	}
	if got := jobs[splitCoverageJob].RunsOn; got != devcontainerRunsOn {
		t.Errorf("%s runs-on = %q, want %q", splitCoverageJob, got, devcontainerRunsOn)
	}
}

// integrationRunsOn is the integration job's runs-on (Tenant order
// 2026-11-27 17:18Z): the preflight runner_integration output, which is
// bigdisk-docker on a push to main or a same-repository pull request
// whatever the balance picks, so the integration image build never lands on
// a hosted runner's small disk; 'bigdisk' off github.com.
const integrationRunsOn = `${{ github.server_url == 'https://github.com' && fromJSON(needs.preflight.outputs.runner_integration) || 'bigdisk' }}`

func TestCIIntegrationKeepsBigdiskDocker(t *testing.T) {
	wf := readDigestWorkflow(t)
	j, ok := wf.Jobs["integration"]
	if !ok {
		t.Fatal("ci.yml has no integration job")
	}
	if j.RunsOn != integrationRunsOn {
		t.Errorf("integration runs-on = %q, want %q", j.RunsOn, integrationRunsOn)
	}
	if !slices.Contains(j.Needs, preflightJob) {
		t.Errorf("integration reads needs.preflight.outputs.runner_integration but does not need %s", preflightJob)
	}
}

// TestCIDevcontainerCoverageSkipsAfterFailedBuild: #2240's rule, now at job
// level. coverage needs image-build and its if: carries no status function,
// so a failed, cancelled or skipped image-build skips coverage.
func TestCIDevcontainerCoverageSkipsAfterFailedBuild(t *testing.T) {
	jobs := readSplitJobs(t)
	cov := jobs[splitCoverageJob]
	// v1.85/v1.86: the build coverage waits on is the toolchain image's,
	// handed over by the toolchain job. coverage runs beside image (whose
	// make build failure fails the gate on its own), not after it.
	if !slices.Contains(cov.Needs, "toolchain") {
		t.Errorf("%s does not need toolchain, so it runs after a failed toolchain build", splitCoverageJob)
	}
	if slices.Contains(cov.Needs, splitBuildJob) {
		t.Errorf("%s needs %s: v1.86 runs the unit suite beside the build, not after it", splitCoverageJob, splitBuildJob)
	}
	// The v1.85 hand-over prefix !cancelled() is the only status function,
	// and only with a result term for each need: a failed toolchain or
	// preflight still skips coverage.
	rest := strings.ReplaceAll(cov.If, "!cancelled()", "")
	for _, f := range []string{"always()", "failure()", "cancelled()"} {
		if strings.Contains(rest, f) {
			t.Errorf("%s if: %q contains %s, so it runs after a failed toolchain build", splitCoverageJob, cov.If, f)
		}
	}
	if strings.Contains(cov.If, "!cancelled()") {
		for _, term := range []string{"needs.preflight.result == 'success'", toolchainHandover} {
			if !strings.Contains(cov.If, term) {
				t.Errorf("%s if: %q has !cancelled() without %s, so it runs after a failed need", splitCoverageJob, cov.If, term)
			}
		}
	}
	if !strings.Contains(cov.If, "needs.preflight.outputs.verdict == 'run'") {
		t.Errorf("%s if: %q does not wait for the guard's run", splitCoverageJob, cov.If)
	}
	build := jobs[splitBuildJob]
	if i := slices.IndexFunc(build.Steps, func(s splitStep) bool { return s.ID == buildStepID }); i < 0 || !strings.Contains(build.Steps[i].Run, "make build") {
		t.Errorf("%s has no make build step with id: %s", splitBuildJob, buildStepID)
	}
}

func TestCIImageSplitStages(t *testing.T) {
	jobs := readSplitJobs(t)
	want := map[string][]string{
		splitLintJob:     {"make lint"},
		splitBuildJob:    {"scripts/assert-build-tags.sh", "make build"},
		splitCoverageJob: {"make coverage"},
	}
	for name, stages := range want {
		for _, s := range stages {
			if stepRunning(jobs[name], s) < 0 {
				t.Errorf("%s has no step running %q", name, s)
			}
		}
	}
	// Each stage runs once among the three: only coverage runs make
	// coverage, only lint lints, only image builds.
	for name := range want {
		j := jobs[name]
		for owner, stages := range want {
			if name == owner {
				continue
			}
			for _, s := range stages {
				if stepRunning(j, s) >= 0 {
					t.Errorf("%s runs %q, which only %s runs", name, s, owner)
				}
			}
		}
	}
	// v1.80 de-duplicated lint: test-buildgates and check-public-literals
	// run once, as prerequisites of make lint-gates in the Lint Gates job,
	// and gosec runs nightly in scans.yml (make security). None of them is
	// back in lint, and each still runs where v1.80 moved it.
	for _, s := range []string{"make test-buildgates", "make check-public-literals", "make gosec"} {
		if stepRunning(jobs[splitLintJob], s) >= 0 {
			t.Errorf("%s runs %q, which v1.80 moved out of it", splitLintJob, s)
		}
	}
	if stepRunning(jobs["lint-gates"], "make lint-gates") < 0 {
		t.Errorf("lint-gates has no step running %q", "make lint-gates")
	}
	mk := readMakefile(t)
	for target, wants := range map[string][]string{
		"lint-gates": {"test-buildgates", "check-public-literals"},
		"security":   {"gosec"},
	} {
		prereqs, ok := makePrerequisites(mk, target)
		if !ok {
			t.Errorf("Makefile has no %s target", target)
			continue
		}
		for _, w := range wants {
			if !slices.Contains(prereqs, w) {
				t.Errorf("Makefile %s does not run %s (prerequisites %q)", target, w, prereqs)
			}
		}
	}
	scans, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "scans.yml"))
	if err != nil {
		t.Fatalf("read scans.yml: %v", err)
	}
	if !strings.Contains(string(scans), `"make security `) {
		t.Errorf("scans.yml runs no make security, so gosec runs nowhere")
	}
	// coverage reads no step of the job it was split from.
	for _, s := range jobs[splitCoverageJob].Steps {
		if strings.Contains(s.If, "steps."+buildStepID+".") {
			t.Errorf("%s step %q if: reads steps.%s, a step of %s", splitCoverageJob, s.Name, buildStepID, splitBuildJob)
		}
	}
}

func TestCIImageSplitTimeouts(t *testing.T) {
	jobs := readSplitJobs(t)
	cov := jobs[splitCoverageJob].TimeoutMinutes
	if cov <= 0 {
		t.Fatalf("%s has no timeout-minutes", splitCoverageJob)
	}
	bounded := func(what string, tm int) {
		if tm <= 0 || tm > 120 || tm >= cov {
			t.Errorf("%s timeout-minutes = %d, want 1-120 and below %s's %d", what, tm, splitCoverageJob, cov)
		}
	}
	bounded(splitLintJob, jobs[splitLintJob].TimeoutMinutes)

	// #3841: the image job's bound is the build's, as above, plus the limit
	// of the unit test step that only a short pull request run has. The
	// sdk/ts test step of such a run fits in the build's share. The build
	// step has a limit of its own, so a hung build ends as early in every
	// other run as it did before that step came.
	image := jobs[splitBuildJob]
	i := stepRunning(image, "make test-affected")
	if i < 0 {
		t.Fatalf("%s has no step running make test-affected", splitBuildJob)
	}
	unit := image.Steps[i]
	for _, term := range []string{
		"github.event_name == 'pull_request'",
		"vars.CI_MERGE_QUEUE == 'true'",
		"!contains(github.event.pull_request.labels.*.name, 'ci:full')",
	} {
		if !slices.Contains(andTerms(condition(unit.If)), term) {
			t.Errorf("%s step %q if: lacks %s, so its time would count in every run", splitBuildJob, unit.Name, term)
		}
	}
	if unit.TimeoutMinutes <= 0 {
		t.Errorf("%s step %q has no timeout-minutes", splitBuildJob, unit.Name)
	}
	bounded(splitBuildJob+" without its unit test step", image.TimeoutMinutes-unit.TimeoutMinutes)
	const hostedLimit = 360 // a hosted runner ends every job after six hours
	if image.TimeoutMinutes >= hostedLimit {
		t.Errorf("%s timeout-minutes = %d, want below the hosted runners' %d", splitBuildJob, image.TimeoutMinutes, hostedLimit)
	}
	for _, s := range image.Steps {
		if s.ID == buildStepID {
			bounded(splitBuildJob+" step "+s.Name, s.TimeoutMinutes)
		}
	}
}

// runnerSelectStep is the id of the preflight step that picks the hosted
// or the self-hosted pools (ci-template v1.48, ruling 1024; since v1.54 the
// step `Balanced runner pool (ruling 1137)`).
const runnerSelectStep = "runner"

// forkEnv is the step's v1.52 fork env (template verbatim): a pull request
// whose head repository is not this repository, a deleted fork's empty one
// included, takes the hosted default with a ::notice and no API call.
var forkEnv = map[string]string{
	"EVENT":     "${{ github.event_name }}",
	"HEAD_REPO": "${{ github.event.pull_request.head.repo.full_name }}",
	"REF":       "${{ github.ref }}",
	"REPO":      "${{ github.repository }}",
}

// headRepo maps the helpers' fork argument to the HEAD_REPO a pull request
// in repository o/r carries: "false" is the same repository, "true" a fork,
// "" a deleted fork.
func headRepo(fork string) string {
	switch fork {
	case "false":
		return "o/r"
	case "true":
		return "fork/r"
	}
	return ""
}

// stubCurl answers the selector's Actions API calls: one run, and a job
// list whose first page is $STUB_DIR/jobs.json; a later page is
// $STUB_DIR/jobs-more.json when it exists (an incomplete listing), else the
// first page again. Each URL it is asked for is appended to $STUB_LOG.
const stubCurl = `#!/bin/sh
out=; url=
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    -w|-H|--max-time) shift ;;
    *) url=$1 ;;
  esac
  shift
done
echo "$url" >> "$STUB_LOG"
case "$url" in
  */jobs*\&page=1) cat "$STUB_DIR/jobs.json" > "$out" ;;
  */jobs*) if [ -f "$STUB_DIR/jobs-more.json" ]; then cat "$STUB_DIR/jobs-more.json"; else cat "$STUB_DIR/jobs.json"; fi > "$out" ;;
  *) cat "$STUB_DIR/runs.json" > "$out" ;;
esac
printf 200
`

// preflightRunsOn is preflight's runner since ci-template v1.95.0: under
// CI_RUNNER_POOL=balanced, a self-hosted unit with the pool label in
// CI_LIGHT_RUNNER and pr-tier, for the first attempt of a same-repository pull
// request's run; ubuntu-latest for everything else. No other job may carry it.
const preflightRunsOn = `${{ github.server_url == 'https://github.com' && vars.CI_RUNNER_POOL == 'balanced' && github.event_name == 'pull_request' && github.event.pull_request.head.repo.full_name == github.repository && github.run_attempt == 1 && contains(fromJSON('["light","bigdisk","bigdisk-docker"]'), vars.CI_LIGHT_RUNNER) && fromJSON(format('["self-hosted","linux","x64","{0}","pr-tier"]', vars.CI_LIGHT_RUNNER)) || 'ubuntu-latest' }}`

// TestCIPreflightPlacement pins where preflight runs: on ubuntu-latest for
// every event with the variables unset, and on a pull request unit only when
// each condition of preflightRunsOn holds.
func TestCIPreflightPlacement(t *testing.T) {
	wf := readDigestWorkflow(t)
	j, ok := wf.Jobs[preflightJob]
	if !ok {
		t.Fatalf("ci.yml has no %s job", preflightJob)
	}
	if j.RunsOn != preflightRunsOn {
		t.Errorf("%s runs-on = %q, want %q", preflightJob, j.RunsOn, preflightRunsOn)
	}
	for name, job := range wf.Jobs {
		if name != preflightJob && strings.Contains(job.RunsOn, "CI_LIGHT_RUNNER") {
			t.Errorf("%s runs-on reads CI_LIGHT_RUNNER: only %s may (v1.95.0)", name, preflightJob)
		}
	}
	const gh, repo = "https://github.com", "o/r"
	place := func(server, event, head, pool, light string, attempt float64) string {
		return runsOnValue(t, j.RunsOn, map[string]any{
			"github.server_url":                             server,
			"github.event_name":                             event,
			"github.event.pull_request.head.repo.full_name": head,
			"github.repository":                             repo,
			"github.run_attempt":                            attempt,
			"vars.CI_RUNNER_POOL":                           pool,
			"vars.CI_LIGHT_RUNNER":                          light,
		})
	}
	for _, event := range append(slices.Clone(ciEvents), "pull_request_target") {
		if got := place(gh, event, repo, "", "", 1); got != hostedRunner {
			t.Errorf("%s with the variables unset runs on %q, want %q", event, got, hostedRunner)
		}
		if event == "pull_request" {
			continue
		}
		if got := place(gh, event, repo, "balanced", "bigdisk", 1); got != hostedRunner {
			t.Errorf("%s under balanced runs on %q, want %q", event, got, hostedRunner)
		}
	}
	for _, light := range []string{"light", "bigdisk", "bigdisk-docker"} {
		want := `["self-hosted","linux","x64","` + light + `","pr-tier"]`
		if got := place(gh, "pull_request", repo, "balanced", light, 1); got != want {
			t.Errorf("pull_request with CI_LIGHT_RUNNER=%s runs on %q, want %q", light, got, want)
		}
	}
	for _, tc := range []struct {
		name, server, head, pool, light string
		attempt                         float64
	}{
		{"a fork", gh, "fork/r", "balanced", "bigdisk", 1},
		{"a deleted head repository", gh, "", "balanced", "bigdisk", 1},
		{"a re-run", gh, repo, "balanced", "bigdisk", 2},
		{"pool hosted", gh, repo, "hosted", "bigdisk", 1},
		{"pool self-hosted", gh, repo, "self-hosted", "bigdisk", 1},
		{"pool unset", gh, repo, "", "bigdisk", 1},
		{"CI_LIGHT_RUNNER unset", gh, repo, "balanced", "", 1},
		{"CI_LIGHT_RUNNER of another pool", gh, repo, "balanced", "release", 1},
		{"part of an allowed label", gh, repo, "balanced", "big", 1},
		{"another server", "https://git.example", repo, "balanced", "bigdisk", 1},
	} {
		if got := place(tc.server, "pull_request", tc.head, tc.pool, tc.light, tc.attempt); got != hostedRunner {
			t.Errorf("pull_request, %s: runs on %q, want %q", tc.name, got, hostedRunner)
		}
	}
	// The withdrawn variables do not reach the job.
	for _, bad := range []string{"CI_PREFLIGHT_RUNS_ON", "CI_QUEUE_RUNNER_LABEL"} {
		if strings.Contains(j.RunsOn, bad) {
			t.Errorf("%s runs-on names %q, withdrawn by v1.76 and v1.94.0", preflightJob, bad)
		}
	}
}

// runRunnerSelect runs the selector script with the stub curl, as a pull
// request with FORK_PR=fork, and returns its GITHUB_OUTPUT and the API
// URLs it asked for.
func runRunnerSelect(t *testing.T, script, fork string) (output, calls string) {
	t.Helper()
	output, calls, _ = runRunnerSelectListing(t, script, fork, 12, 12)
	return output, calls
}

// runRunnerSelectListing runs the selector as runRunnerSelect does, with a
// first job page of listed hosted jobs in progress under a total_count of
// total. When total exceeds listed, every later page is empty: the listing
// is incomplete. It also returns the selector's own log. The limits are
// CI_HOSTED_SHARE 12 and 10 units of each self-hosted label. No job waits for
// a self-hosted unit, so the run goes self-hosted (v1.90.0).
func runRunnerSelectListing(t *testing.T, script, fork string, listed, total int) (output, calls, log string) {
	t.Helper()
	return runRunnerSelectEvent(t, script, fork, "pull_request", "refs/pull/1/merge", listed, total)
}

// runRunnerSelectEvent runs the selector for one event on one ref (v1.60
// reads "$EVENT:$REF" under set -u, so REF is always set).
func runRunnerSelectEvent(t *testing.T, script, fork, event, ref string, listed, total int) (output, calls, log string) {
	t.Helper()
	jobs := make([]string, listed)
	for i := range jobs {
		jobs[i] = `{"status":"in_progress","labels":["ubuntu-latest"],"run_id":7}`
	}
	return runRunnerSelectJobs(t, script, fork, event, ref, jobs, total)
}

// runRunnerSelectJobs runs the selector with run 7's jobs listed as given;
// env entries override the defaults (the balanced pool on a private repository).
// The selector must exit 0.
func runRunnerSelectJobs(t *testing.T, script, fork, event, ref string, jobs []string, total int, env ...string) (output, calls, log string) {
	t.Helper()
	output, calls, log, rc := runRunnerSelectRC(t, script, fork, event, ref, jobs, total, env...)
	if rc != 0 {
		t.Fatalf("selector (fork=%s): exit %d\n%s", fork, rc, log)
	}
	return output, calls, log
}

// runRunnerSelectRC is runRunnerSelectJobs that returns the selector's exit
// status instead of failing on it (ci-template v1.86.1: an invalid
// CI_RUNNER_POOL, or an unset cap under balanced, exits 1).
func runRunnerSelectRC(t *testing.T, script, fork, event, ref string, jobs []string, total int, env ...string) (output, calls, log string, rc int) {
	t.Helper()
	listed := len(jobs)
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte(stubCurl), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "runs.json"), []byte(`{"total_count":1,"workflow_runs":[{"id":7}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	jobsJSON := fmt.Sprintf(`{"total_count":%d,"jobs":[%s]}`, total, strings.Join(jobs, ","))
	if err := os.WriteFile(filepath.Join(dir, "jobs.json"), []byte(jobsJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	if total > listed {
		more := fmt.Sprintf(`{"total_count":%d,"jobs":[]}`, total)
		if err := os.WriteFile(filepath.Join(dir, "jobs-more.json"), []byte(more), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "output")
	callLog := filepath.Join(dir, "calls")
	for _, f := range []string{out, callLog} {
		if err := os.WriteFile(f, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("bash", "-c", script)
	cmd.Env = append(os.Environ(),
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
		"SERVER=https://github.com",
		"API=https://api.example/repos/o/r/actions",
		"RUN_ID=1",
		"JOB_TOKEN=x",
		"HS=12",
		"C1=10",
		"C2=10",
		"EVENT="+event,
		"REF="+ref,
		"REPO=o/r",
		"HEAD_REPO="+headRepo(fork),
		"GITHUB_OUTPUT="+out,
		"RUNNER_TEMP="+dir,
		"STUB_DIR="+dir,
		"STUB_LOG="+callLog,
		"POOL=balanced",
		"PRIVATE=true",
		"ML=",
		"MLD=",
	)
	cmd.Env = append(cmd.Env, env...)
	b, err := cmd.CombinedOutput()
	if ee, ok := err.(*exec.ExitError); ok {
		rc = ee.ExitCode()
	} else if err != nil {
		t.Fatalf("selector (fork=%s): %v\n%s", fork, err, b)
	}
	o, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	c, err := os.ReadFile(callLog)
	if err != nil {
		t.Fatal(err)
	}
	return string(o), string(c), string(b), rc
}

func TestCIRunnerSelectionKeepsForkPullRequestsHosted(t *testing.T) {
	wf := readDigestWorkflow(t)
	var step *digestStep
	for i, s := range wf.Jobs[preflightJob].Steps {
		if s.ID == runnerSelectStep {
			step = &wf.Jobs[preflightJob].Steps[i]
		}
	}
	if step == nil {
		t.Fatalf("%s has no step with id: %s", preflightJob, runnerSelectStep)
	}
	for k, want := range forkEnv {
		if got := step.Env[k]; got != want {
			t.Fatalf("%s step %s env %s = %q, want %q", preflightJob, runnerSelectStep, k, got, want)
		}
	}
	if _, ok := step.Env["FORK_PR"]; ok {
		t.Errorf("%s step %s still sets FORK_PR: v1.52 reads EVENT, HEAD_REPO and REPO", preflightJob, runnerSelectStep)
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed: the selector script needs it", tool)
		}
	}
	const hosted = "runner=\"ubuntu-latest\"\nrunner_docker=\"ubuntu-latest\"\nrunner_integration=\"ubuntu-latest\"\n"
	const overflow = "runner=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk\"]\nrunner_docker=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\nrunner_integration=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\n"

	// A same-repository run with no own job waiting goes self-hosted: the stub
	// reaches the self-hosted branch, so the fork case below tests the fork
	// check.
	if out, _ := runRunnerSelect(t, step.Run, "false"); out != overflow {
		t.Errorf("same-repository run, no own job waiting: output %q, want %q", out, overflow)
	}
	for _, fork := range []string{"true", ""} {
		out, calls := runRunnerSelect(t, step.Run, fork)
		if out != hosted {
			t.Errorf("fork=%q, no own job waiting: output %q, want %q", fork, out, hosted)
		}
		if calls != "" {
			t.Errorf("fork=%q: the selector called the Actions API:\n%s", fork, calls)
		}
	}
}

// TestCIRunnerSelectionRefusedEventsStayHosted pins v1.60 (handbook
// 1bea157) as v1.66 words it: the self-hosted runners accept only a push to
// main or a pull request, so every other event, a merge_group run included
// (v1.94.0), takes the hosted default with a notice and no Actions API call,
// while a push to main with no own job waiting goes self-hosted (v1.90.0).
func TestCIRunnerSelectionRefusedEventsStayHosted(t *testing.T) {
	wf := readDigestWorkflow(t)
	var script string
	for _, s := range wf.Jobs[preflightJob].Steps {
		if s.ID == runnerSelectStep {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatalf("%s has no step with id: %s", preflightJob, runnerSelectStep)
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed: the selector script needs it", tool)
		}
	}
	const hosted = "runner=\"ubuntu-latest\"\nrunner_docker=\"ubuntu-latest\"\nrunner_integration=\"ubuntu-latest\"\n"
	const overflow = "runner=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk\"]\nrunner_docker=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\nrunner_integration=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\n"
	for _, tc := range []struct {
		event, ref string
		want       string
		apiCall    bool
	}{
		{"push", "refs/heads/main", overflow, true},
		{"pull_request", "refs/pull/1/merge", overflow, true},
		{"workflow_dispatch", "refs/heads/main", hosted, false},
		{"workflow_dispatch", "refs/heads/feature", hosted, false},
		{"schedule", "refs/heads/main", hosted, false},
		{"push", "refs/heads/feature", hosted, false},
		{"merge_group", "refs/heads/feature", hosted, false},
	} {
		t.Run(tc.event+" "+tc.ref, func(t *testing.T) {
			out, calls, log := runRunnerSelectEvent(t, script, "false", tc.event, tc.ref, 12, 12)
			if out != tc.want {
				t.Errorf("output %q, want %q\n%s", out, tc.want, log)
			}
			if got := calls != ""; got != tc.apiCall {
				t.Errorf("Actions API called = %v, want %v:\n%s", got, tc.apiCall, calls)
			}
			if !tc.apiCall {
				note := "::notice::runner selection: event " + tc.event + " on " + tc.ref + " is not a push to main, a pull request or a merge queue run"
				if tc.event == "merge_group" {
					note = "::notice::runner selection: a merge_group run; every job of this run takes the GitHub-hosted default"
				}
				if !strings.Contains(log, note) {
					t.Errorf("log lacks %q:\n%s", note, log)
				}
			}
		})
	}
}

// TestCIRunnerSelectionV164Pool pins ci-template v1.86.1's CI_RUNNER_POOL
// (hosted, self-hosted or balanced; any other value fails; v1.64 made it
// hosted), the v1.63 main-only labels, the choice by the measured queues
// (v1.90.0) and v1.94.0's hosted merge_group run, whatever the pool and the
// queue label say. Integration keeps bigdisk-docker under every value for a
// push to main and a same-repository pull request (Tenant order 2026-11-27
// 17:18Z).
func TestCIRunnerSelectionV164Pool(t *testing.T) {
	wf := readDigestWorkflow(t)
	var script string
	for _, s := range wf.Jobs[preflightJob].Steps {
		if s.ID == runnerSelectStep {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatalf("%s has no step with id: %s", preflightJob, runnerSelectStep)
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed: the selector script needs it", tool)
		}
	}
	const (
		hosted   = "runner=\"ubuntu-latest\"\nrunner_docker=\"ubuntu-latest\"\nrunner_integration=\"ubuntu-latest\"\n"
		mainOnly = "runner=[\"self-hosted\",\"linux\",\"x64\",\"m1\"]\nrunner_docker=[\"self-hosted\",\"linux\",\"x64\",\"m1-docker\"]\nrunner_integration=[\"self-hosted\",\"linux\",\"x64\",\"m1-docker\"]\n"
	)
	hostedJob := `{"status":"in_progress","labels":["ubuntu-latest"],"run_id":7}`
	twelve := make([]string, 12)
	for i := range twelve {
		twelve[i] = hostedJob
	}
	old := time.Now().Add(-900 * time.Second).UTC().Format("2006-01-02T15:04:05Z")
	queuedSelfHosted := `{"status":"queued","labels":["self-hosted","linux","x64","bigdisk-docker"],"run_id":7,"created_at":"` + old + `"}`
	waiting := []string{hostedJob, hostedJob, hostedJob, hostedJob, hostedJob, queuedSelfHosted}
	queuedHosted := `{"status":"queued","labels":["ubuntu-latest"],"run_id":7,"created_at":"` + old + `"}`
	// hostedBacklog is the hosted share used (13 of 12), a hosted job queued
	// 900 s and none self-hosted.
	hostedBacklog := append(slices.Clone(twelve), queuedHosted)
	// bothWaiting adds a self-hosted job queued as long: a tie, self-hosted.
	bothWaiting := append(slices.Clone(hostedBacklog), queuedSelfHosted)
	// hostedShorter has the hosted job queued for 60 s: hosted waits less.
	recent := time.Now().Add(-60 * time.Second).UTC().Format("2006-01-02T15:04:05Z")
	hostedShorter := []string{queuedSelfHosted, `{"status":"queued","labels":["ubuntu-latest"],"run_id":7,"created_at":"` + recent + `"}`}
	// hostedUndated has the hosted job queued with no created_at: its wait is
	// unknown, so the hosted share decides, below it and at it.
	undated := `{"status":"queued","labels":["ubuntu-latest"],"run_id":7}`
	hostedUndated := []string{queuedSelfHosted, undated}
	hostedUndatedAtShare := append(slices.Clone(twelve), hostedUndated...)
	// atShare is the hosted share used and a self-hosted job queued.
	atShare := append(slices.Clone(twelve), queuedSelfHosted)
	const (
		overflow    = "runner=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk\"]\nrunner_docker=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\nrunner_integration=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\n"
		allPR       = "runner=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk\",\"pr-tier\"]\nrunner_docker=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\",\"pr-tier\"]\nrunner_integration=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\",\"pr-tier\"]\n"
		hostNote    = "::notice::runner selection: CI_RUNNER_POOL=hosted; every job of this run but Integration takes the GitHub-hosted default"
		selfNote    = "::notice::runner selection: CI_RUNNER_POOL=self-hosted; this run's jobs run on the self-hosted pools"
		undatedNote = "::notice::runner selection: fallback to the hosted share, the queues cannot be compared: a queued job has no readable created_at"
		// v1.94.0: no value of the pool or a label moves a merge_group run.
		mergeNote = "::notice::runner selection: a merge_group run; every job of this run takes the GitHub-hosted default"
	)
	queue := "refs/heads/gh-readonly-queue/main/pr-1-" + strings.Repeat("0123456789", 4)
	for _, tc := range []struct {
		name, fork, event, ref string
		jobs                   []string
		env                    []string
		want, note             string
		apiCall                bool
	}{
		// v1.86.1: hosted keeps Integration on bigdisk-docker for a push to
		// main and a same-repository pull request, since a hosted disk is too
		// small for the integration image.
		{"hosted, same-repository pull request", "false", "pull_request", "refs/pull/1/merge", twelve,
			[]string{"POOL=hosted"}, hosted, hostNote, false},
		{"hosted, fork pull request", "true", "pull_request", "refs/pull/1/merge", twelve,
			[]string{"POOL=hosted"}, hosted, "a fork", false},
		{"hosted, merge_group", "false", "merge_group", queue, twelve,
			[]string{"POOL=hosted"}, hosted, mergeNote, false},
		{"pool unset, merge_group", "false", "merge_group", queue, nil,
			[]string{"POOL="}, hosted, mergeNote, false},
		{"pool invalid, merge_group", "false", "merge_group", queue, nil,
			[]string{"POOL=selfhosted"}, hosted, mergeNote, false},
		{"hosted, the caps and share unset", "false", "push", "refs/heads/main", twelve,
			[]string{"POOL=hosted", "HS=", "C1=", "C2="}, hosted, hostNote, false},
		// v1.86.1: self-hosted puts every job on the pools, with no count.
		{"self-hosted, push to main", "false", "push", "refs/heads/main", nil,
			[]string{"POOL=self-hosted", "HS=", "C1=", "C2="}, overflow, selfNote, false},
		{"self-hosted, same-repository pull request", "false", "pull_request", "refs/pull/1/merge", nil,
			[]string{"POOL=self-hosted"}, overflow, selfNote, false},
		{"self-hosted, fork pull request", "true", "pull_request", "refs/pull/1/merge", nil,
			[]string{"POOL=self-hosted"}, hosted, "a fork", false},
		{"self-hosted, merge_group, queue label", "false", "merge_group", queue, nil,
			[]string{"POOL=self-hosted", "QL=merge-queue"}, hosted, mergeNote, false},
		{"balanced, push to main with main-only labels", "false", "push", "refs/heads/main", twelve,
			[]string{"ML=m1", "MLD=m1-docker"}, mainOnly, "ci-template v1.63", false},
		{"balanced, push to main never takes the queue label", "false", "push", "refs/heads/main", twelve,
			[]string{"ML=m1", "MLD=m1-docker", "QL=merge-queue"}, mainOnly, "ci-template v1.63", false},
		{"hosted, merge_group, queue label", "false", "merge_group", queue, twelve,
			[]string{"POOL=hosted", "QL=merge-queue"}, hosted, mergeNote, false},
		{"hosted, pull request never takes the queue label", "false", "pull_request", "refs/pull/1/merge", twelve,
			[]string{"POOL=hosted", "QL=merge-queue"}, hosted, hostNote, false},
		{"hosted, merge_group, invalid queue label", "false", "merge_group", queue, twelve,
			[]string{"POOL=hosted", "QL=Bad_Label"}, hosted, mergeNote, false},
		// v1.90.0: a self-hosted job waits and no hosted one: hosted, whatever
		// the share holds on a public repository; none waits there:
		// self-hosted; both wait: the shorter wait, a tie self-hosted.
		{"balanced, public, bigdisk-docker queued 900 s", "false", "push", "refs/heads/main", waiting,
			[]string{"PRIVATE=false"}, hosted, "::notice::runner selection: hosted free (v1.90.0): 1 self-hosted queued, the oldest for 9", true},
		{"balanced, public, at the hosted share, bigdisk-docker queued", "false", "push", "refs/heads/main", atShare,
			[]string{"PRIVATE=false"}, hosted, "::notice::runner selection: hosted free (v1.90.0)", true},
		{"balanced, private, at the hosted share, bigdisk-docker queued", "false", "push", "refs/heads/main", atShare,
			nil, overflow, "::notice::runner selection: hosted share used (v1.90.0)", true},
		{"balanced, public, hosted queued 900 s, no self-hosted job queued", "false", "push", "refs/heads/main", hostedBacklog,
			[]string{"PRIVATE=false"}, overflow, "::notice::runner selection: own runners free (v1.90.0)", true},
		{"balanced, public, both pools queued 900 s", "false", "push", "refs/heads/main", bothWaiting,
			[]string{"PRIVATE=false"}, overflow, "::notice::runner selection: both pools wait (v1.90.0), the shorter wait: self-hosted 9", true},
		{"balanced, public, both pools queued, hosted waits less", "false", "push", "refs/heads/main", hostedShorter,
			[]string{"PRIVATE=false"}, hosted, "::notice::runner selection: both pools wait (v1.90.0), the shorter wait: self-hosted 9", true},
		// A queued job with no created_at has an unknown wait, not one of 0 s.
		{"balanced, public, both pools queued, the hosted wait unknown, below the hosted share", "false", "push", "refs/heads/main", hostedUndated,
			[]string{"PRIVATE=false"}, hosted, undatedNote, true},
		{"balanced, public, both pools queued, the hosted wait unknown, above the hosted share", "false", "push", "refs/heads/main", hostedUndatedAtShare,
			[]string{"PRIVATE=false"}, overflow, undatedNote, true},
		// Only a job that asks for this run's label waits for its units.
		{"balanced, pull request with its own label, a pool job without it queued", "false", "pull_request", "refs/pull/1/merge", waiting,
			[]string{"PRIVATE=false", "PL=pr-tier"}, allPR, "::notice::runner selection: own runners free (v1.90.0)", true},
		// v1.94.0: under balanced too, before any count.
		{"balanced, merge_group, queue label, hosted below its share", "false", "merge_group", queue, []string{hostedJob},
			[]string{"QL=merge-queue"}, hosted, mergeNote, false},
		{"balanced, merge_group, queue label, a pool job of another event queued 900 s", "false", "merge_group", queue, waiting,
			[]string{"PRIVATE=false", "QL=merge-queue"}, hosted, mergeNote, false},
		{"balanced, merge_group, hosted at its share and queued 900 s", "false", "merge_group", queue, hostedBacklog,
			[]string{"PRIVATE=false"}, hosted, mergeNote, false},
		{"balanced, merge_group, the jobs cannot be counted", "false", "merge_group", queue, []string{"7"},
			nil, hosted, mergeNote, false},
		// #3734: a count that cannot be read is no overflow. The job list
		// entry 7 is no object, so the jobs cannot be counted.
		{"balanced, push to main, the jobs cannot be counted", "false", "push", "refs/heads/main", []string{"7"},
			nil, hosted, "::warning::runner selection: the job list could not be counted; every job of this run but Integration takes the GitHub-hosted default", true},
		{"balanced, pull request never takes the queue label", "false", "pull_request", "refs/pull/1/merge", []string{hostedJob},
			[]string{"QL=merge-queue"}, overflow, "::notice::runner selection: own runners free (v1.90.0)", true},
		{"balanced, no own job waiting", "false", "push", "refs/heads/main", []string{hostedJob},
			nil, overflow, "::notice::runner selection: own runners free (v1.90.0): no self-hosted job of this repository waits for the units this run would use (hosted: 1 of 12, 0 queued)", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, calls, log := runRunnerSelectJobs(t, script, tc.fork, tc.event, tc.ref, tc.jobs, len(tc.jobs), tc.env...)
			if out != tc.want {
				t.Errorf("output %q, want %q\n%s", out, tc.want, log)
			}
			if got := calls != ""; got != tc.apiCall {
				t.Errorf("Actions API called = %v, want %v:\n%s", got, tc.apiCall, calls)
			}
			if !strings.Contains(log, tc.note) {
				t.Errorf("log lacks %q:\n%s", tc.note, log)
			}
		})
	}
}

// TestCIRunnerSelectionPoolValues pins ci-template v1.86.1 (owner order
// 12-11, ruling 1959): CI_RUNNER_POOL is hosted, self-hosted or balanced;
// any other value, unset or empty included, and under balanced a cap or
// share that is unset, 0 or not a whole number, fails the selector with an
// ::error:: naming it, before any Actions API call and with no output, so
// no job (Integration included) picks a pool by default.
func TestCIRunnerSelectionPoolValues(t *testing.T) {
	wf := readDigestWorkflow(t)
	var script string
	for _, s := range wf.Jobs[preflightJob].Steps {
		if s.ID == runnerSelectStep {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatalf("%s has no step with id: %s", preflightJob, runnerSelectStep)
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed: the selector script needs it", tool)
		}
	}
	for _, tc := range []struct {
		name, fork, event, ref string
		env                    []string
		errText                string
	}{
		{"pool empty, push to main", "false", "push", "refs/heads/main", []string{"POOL="}, "CI_RUNNER_POOL='' is not hosted, self-hosted or balanced"},
		{"pool Balanced, pull request", "false", "pull_request", "refs/pull/1/merge", []string{"POOL=Balanced"}, "CI_RUNNER_POOL='Balanced' is not hosted, self-hosted or balanced"},
		{"pool selfhosted, push to main", "false", "push", "refs/heads/main", []string{"POOL=selfhosted"}, "CI_RUNNER_POOL='selfhosted' is not hosted, self-hosted or balanced"},
		{"pool with a space, fork pull request", "true", "pull_request", "refs/pull/1/merge", []string{"POOL=hosted x"}, "CI_RUNNER_POOL='hosted?x' is not hosted, self-hosted or balanced"},
		{"balanced, CI_SELF_HOSTED_BIGDISK unset", "false", "push", "refs/heads/main", []string{"C1="}, "CI_RUNNER_POOL=balanced needs CI_SELF_HOSTED_BIGDISK, a whole number above 0; it is ''"},
		{"balanced, CI_SELF_HOSTED_BIGDISK_DOCKER 0", "false", "pull_request", "refs/pull/1/merge", []string{"C2=0"}, "CI_RUNNER_POOL=balanced needs CI_SELF_HOSTED_BIGDISK_DOCKER, a whole number above 0; it is '0'"},
		{"balanced, CI_HOSTED_SHARE unset (no default of 12)", "false", "push", "refs/heads/main", []string{"HS="}, "CI_RUNNER_POOL=balanced needs CI_HOSTED_SHARE, a whole number above 0; it is ''"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, calls, log, rc := runRunnerSelectRC(t, script, tc.fork, tc.event, tc.ref, nil, 0, tc.env...)
			if rc != 1 {
				t.Errorf("exit %d, want 1\n%s", rc, log)
			}
			if out != "" {
				t.Errorf("output %q, want none\n%s", out, log)
			}
			if calls != "" {
				t.Errorf("the selector called the Actions API:\n%s", calls)
			}
			if !strings.Contains(log, "::error::runner selection: "+tc.errText) {
				t.Errorf("log lacks the ::error:: %q:\n%s", tc.errText, log)
			}
		})
	}
}

// TestCIRunnerSelectionShortListIsALowerBound pins template v1.59 (handbook
// b18e6499, #113): a listing short of its total_count is read once more and,
// still short, is a lower bound named in a ::notice. A queue in which it shows
// no queued job is unknown, so the hosted share decides. Only a failed call
// goes hosted with a ::warning (v1.54 sent every short listing hosted).
func TestCIRunnerSelectionShortListIsALowerBound(t *testing.T) {
	wf := readDigestWorkflow(t)
	var script string
	for _, s := range wf.Jobs[preflightJob].Steps {
		if s.ID == runnerSelectStep {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatalf("%s has no step with id: %s", preflightJob, runnerSelectStep)
	}
	for _, tool := range []string{"bash", "jq"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed: the selector script needs it", tool)
		}
	}
	const overflow = "runner=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk\"]\nrunner_docker=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\nrunner_integration=[\"self-hosted\",\"linux\",\"x64\",\"bigdisk-docker\"]\n"
	const hosted = "runner=\"ubuntu-latest\"\nrunner_docker=\"ubuntu-latest\"\nrunner_integration=\"ubuntu-latest\"\n"
	const fallback = "::notice::runner selection: fallback to the hosted share, the queues cannot be compared: the listing is short and shows no queued "
	inProgress := `{"status":"in_progress","labels":["ubuntu-latest"],"run_id":7}`
	waits := `{"status":"queued","labels":["self-hosted","linux","x64","bigdisk-docker"],"run_id":7}`
	for _, tc := range []struct {
		name   string
		listed int
		last   string // the last listed job
		want   string
		why    string
	}{
		// None of the listed jobs is queued, so neither queue is known:
		// self-hosted at the hosted share (12 of 12), hosted below it.
		{"short list that fills the hosted share", 12, inProgress, overflow, fallback + "self-hosted or hosted job (hosted 12 of CI_HOSTED_SHARE=12)"},
		{"short list below every limit", 5, inProgress, hosted, fallback + "self-hosted or hosted job (hosted 5 of CI_HOSTED_SHARE=12)"},
		// A listed job waits for an own unit: only the hosted queue is unknown.
		{"short list with an own job waiting", 5, waits, hosted, fallback + "hosted job (hosted 4 of CI_HOSTED_SHARE=12)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			jobs := slices.Repeat([]string{inProgress}, tc.listed)
			jobs[tc.listed-1] = tc.last
			out, calls, log := runRunnerSelectJobs(t, script, "false", "pull_request", "refs/pull/1/merge", jobs, 20)
			if out != tc.want {
				t.Errorf("%d of 20 jobs listed: output %q, want %q\n%s", tc.listed, out, tc.want, log)
			}
			if !strings.Contains(calls, "&page=2") {
				t.Errorf("%d of 20 jobs listed: the selector did not ask for the next page:\n%s", tc.listed, calls)
			}
			if n := strings.Count(calls, "/runs/7/jobs?filter=latest&per_page=100&page=1\n"); n != 2 {
				t.Errorf("%d of 20 jobs listed: the selector read the short listing %d times, want 2:\n%s", tc.listed, n, calls)
			}
			if strings.Contains(calls, "&page=3") {
				t.Errorf("%d of 20 jobs listed: the selector read past the empty page:\n%s", tc.listed, calls)
			}
			short := fmt.Sprintf("::notice::runner selection: the listing returned fewer entries than its total (runs/7/jobs?filter=latest: %d of 20 entries); the counts are a lower bound", tc.listed)
			for _, note := range []string{short, tc.why} {
				if !strings.Contains(log, note) {
					t.Errorf("%d of 20 jobs listed: log lacks %q:\n%s", tc.listed, note, log)
				}
			}
			if strings.Contains(log, "::warning::") {
				t.Errorf("%d of 20 jobs listed: a short listing printed a ::warning:\n%s", tc.listed, log)
			}
		})
	}
}

// scheduleGuardProblems lists every branch of the guard's schedule chain
// that names github.com and settles the verdict without counting runs.
func scheduleGuardProblems(script string) []string {
	lines := strings.Split(script, "\n")
	start := -1
	for i, l := range lines {
		if strings.TrimSpace(l) == scheduleBranch {
			start = i
			break
		}
	}
	if start < 0 {
		return []string{"the schedule guard has no " + scheduleBranch + " branch"}
	}
	indent := len(lines[start]) - len(strings.TrimLeft(lines[start], " "))
	var problems []string
	var cond string
	var body []string
	flush := func() {
		if strings.Contains(cond, "https://github.com") && !strings.Contains(strings.Join(body, "\n"), `runs "`) {
			problems = append(problems, "the branch "+strings.TrimSpace(cond)+" settles a schedule run without counting main's active push runs")
		}
	}
	for _, l := range lines[start+1:] {
		lead := len(l) - len(strings.TrimLeft(l, " "))
		tl := strings.TrimSpace(l)
		if lead == indent && (strings.HasPrefix(tl, "elif ") || tl == "else" || tl == "fi") {
			flush()
			if tl == "fi" {
				return problems
			}
			cond, body = tl, nil
			continue
		}
		body = append(body, tl)
	}
	return append(problems, "the schedule guard's chain has no closing fi")
}

func TestCIScheduleGuardCountsRunsOnGitHub(t *testing.T) {
	wf := readDigestWorkflow(t)
	var script string
	for _, s := range wf.Jobs[preflightJob].Steps {
		if strings.Contains(s.Run, scheduleBranch) {
			script = s.Run
		}
	}
	if script == "" {
		t.Fatalf("%s has no schedule guard step", preflightJob)
	}
	for _, p := range scheduleGuardProblems(script) {
		t.Error(p)
	}
}

func TestScheduleGuardProblemsCatchAnUncountedBranch(t *testing.T) {
	const bad = `if [ "$verdict" != run ]; then
  :
elif [ "$EVENT" != schedule ]; then
  echo "not a schedule run: no check"
elif [ "$SERVER" = https://github.com ]; then
  echo "no check"
elif runs "$JOB_TOKEN"; then
  echo counted
fi`
	if p := scheduleGuardProblems(bad); len(p) != 1 {
		t.Fatalf("want one problem, got %q", p)
	}
	good := strings.Replace(bad, `echo "no check"`, `runs "$JOB_TOKEN" || verdict=unreadable`, 1)
	if p := scheduleGuardProblems(good); len(p) != 0 {
		t.Fatalf("want no problem, got %q", p)
	}
}

// varsRef matches a repository variable reference, ${{ vars.NAME }}.
var varsRef = regexp.MustCompile(`\bvars\.[A-Za-z0-9_]+`)

// maskRegistryCase is the v1.53 case arm of ci-mask-lan.sh: every variable
// whose name ends in _REGISTRY is scanned.
const maskRegistryCase = "| *_REGISTRY |"

// TestCIMaskStepsReadNoRepositoryVariable: go-xkms deviates from template
// v1.53 (handbook 17803e85) on purpose. No Mask the LAN addresses step
// puts a repository variable in its env block, because Actions prints a
// step's env unredacted before the step runs, so an internal registry in a
// variable would be logged before any mask. An internal registry is a
// secret, never a variable (the template fix is with the Software
// Department). ci-mask-lan.sh still scans every *_REGISTRY variable.
func TestCIMaskStepsReadNoRepositoryVariable(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var raw struct {
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	masks := 0
	for name, node := range raw.Jobs {
		var job digestJob
		if err := node.Decode(&job); err != nil {
			t.Fatalf("decode job %s: %v", name, err)
		}
		for _, s := range job.Steps {
			if strings.TrimSpace(s.Run) != maskLANScript {
				continue
			}
			masks++
			for k, v := range s.Env {
				if varsRef.MatchString(v) {
					t.Errorf("%s mask step env %s = %q: a repository variable is printed unredacted before the mask runs", name, k, v)
				}
			}
		}
	}
	if masks == 0 {
		t.Fatalf("%s has no step running %s", ciWorkflow, maskLANScript)
	}
	if !varsRef.MatchString("${{ vars.CI_IMAGE_REGISTRY }}") {
		t.Fatal("varsRef does not match a repository variable reference")
	}
	script, err := os.ReadFile(filepath.Join(maskLANRoot, maskLANScript))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), maskRegistryCase) {
		t.Errorf("%s case pattern lacks %q: v1.53 scans every *_REGISTRY variable", maskLANScript, maskRegistryCase)
	}
}
