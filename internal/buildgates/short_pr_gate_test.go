package buildgates

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// shortPR is the short pull request run (#3841): a pull request under the
// merge queue without the ci:full label.
const shortPR = "github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true' &&" +
	" !contains(github.event.pull_request.labels.*.name, 'ci:full')"

// notShortPR is the if: term of a job that only the merge queue runs: the
// negation of shortPR.
const notShortPR = "(github.event_name != 'pull_request' || vars.CI_MERGE_QUEUE != 'true' ||" +
	" contains(github.event.pull_request.labels.*.name, 'ci:full'))"

// ownQueueTermJobs are the jobs that left the pull request run with #3841 and
// carry notShortPR.
var ownQueueTermJobs = []string{"coverage", "coverage-total", "lint-gates", "static-analysis"}

// fullTierJobs are the jobs that ran on a pull request only with ci:full
// before #3841 and keep that condition.
var fullTierJobs = []string{"build-raft", "hsm-device", "integration", "integration-images", "nested-module-test"}

// shortPRJobs are the jobs of a short pull request run.
var shortPRJobs = []string{
	"build", "ci-gate", "gitleaks", "image", "lint", "nested-module-build", "preflight", "toolchain",
}

// ciEvent is one kind of run of ci.yml: its context and the jobs it runs.
type ciEvent struct {
	name string
	ctx  map[string]any
	jobs []string
}

// ciEvents returns the four runs #3841 tells apart. Each changes Go code that
// every path scope selects, finds no toolchain image to pull, and has every
// job it runs succeed.
func ciEvents() []ciEvent {
	base := map[string]any{
		"github.server_url":                         "https://github.com",
		"github.ref":                                "refs/heads/x",
		"github.event.pull_request.draft":           false,
		"needs.preflight.outputs.verdict":           "run",
		"needs.preflight.outputs.hold":              "",
		"needs.preflight.outputs.docs_only":         "false",
		"needs.preflight.outputs.code_paths":        "true",
		"needs.preflight.outputs.go_paths":          "true",
		"needs.preflight.outputs.lint_gates":        "true",
		"needs.preflight.outputs.integration_paths": "true",
		"needs.preflight.outputs.toolchain_hit":     "false",
		"needs.preflight.outputs.runner_docker":     `"ubuntu-latest"`,
		"needs.preflight.outputs.mq_skip":           "",
		"needs.preflight.outputs.mq_proof":          "",
		"needs.preflight.outputs.proof":             "",
		"vars.CI_MERGE_QUEUE":                       "true",
		"github.event.pull_request.labels.*.name":   []string{"bug"},
		"github.event.merge_group.head_ref":         "",
		"steps.held.outcome":                        "skipped",
		"env.TOOLCHAIN_IMAGE":                       "toolchain",
		"env.NODE_CI_IMAGE":                         "node",
	}
	queued := slices.Concat(shortPRJobs, ownQueueTermJobs)
	full := slices.Concat(queued, fullTierJobs)
	pr := map[string]any{"github.event_name": "pull_request"}
	return []ciEvent{
		{"short pull request", withContext(base, pr), sorted(shortPRJobs)},
		{"ci:full pull request", withContext(withContext(base, pr), map[string]any{
			"github.event.pull_request.labels.*.name": []string{"bug", "ci:full"},
		}), sorted(full)},
		{"pull request without the merge queue", withContext(withContext(base, pr), map[string]any{
			"vars.CI_MERGE_QUEUE": "",
		}), sorted(queued)},
		{"merge group", withContext(base, map[string]any{
			"github.event_name":                       "merge_group",
			"github.event.pull_request.draft":         nil,
			"github.event.pull_request.labels.*.name": nil,
		}), sorted(append(full, "queue-sweep"))},
	}
}

func sorted(names []string) []string {
	out := slices.Clone(names)
	sort.Strings(out)
	return out
}

// readCI parses the repository's ci.yml.
func readCI(t *testing.T) workflow {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	return parseWorkflow(t, data)
}

// statusFunc matches the functions that lift the implicit success() of an if:.
var statusFunc = regexp.MustCompile(`\b(always|cancelled|failure|success)\(\)`)

// jobResults returns each job's result in ctx, where a job that runs
// succeeds. As on a runner, a job whose if: names no status function is
// skipped when a job it needs did not succeed.
func jobResults(t *testing.T, wf workflow, ctx map[string]any) map[string]string {
	t.Helper()
	results := map[string]string{}
	var visit func(name string)
	visit = func(name string) {
		if _, done := results[name]; done {
			return
		}
		results[name] = "visiting"
		run := true
		jobCtx := withContext(ctx, nil)
		for _, need := range wf.Jobs[name].Needs {
			visit(need)
			jobCtx["needs."+need+".result"] = results[need]
			run = run && results[need] == "success"
		}
		cond := wf.Jobs[name].If
		ok, err := evalCondition(cond, jobCtx)
		if err != nil {
			t.Fatalf("%s if: %v", name, err)
		}
		if statusFunc.MatchString(cond) {
			run = true
		}
		results[name] = "skipped"
		if run && ok {
			results[name] = "success"
		}
	}
	for name := range wf.Jobs {
		visit(name)
	}
	return results
}

// jobsWith lists, sorted, the jobs whose result is want.
func jobsWith(results map[string]string, want string) []string {
	var names []string
	for name, r := range results {
		if r == want {
			names = append(names, name)
		}
	}
	return sorted(names)
}

// TestCIJobsOfEachEvent pins the exact jobs of each kind of run (#3841).
func TestCIJobsOfEachEvent(t *testing.T) {
	wf := readCI(t)
	for _, ev := range ciEvents() {
		t.Run(ev.name, func(t *testing.T) {
			if got := jobsWith(jobResults(t, wf, ev.ctx), "success"); !slices.Equal(got, ev.jobs) {
				t.Errorf("jobs run:\n got %v\nwant %v", got, ev.jobs)
			}
		})
	}
}

// exprInText matches one ${{ }} expression of an env value or a script.
var exprInText = regexp.MustCompile(`\$\{\{(.*?)\}\}`)

// renderExprs replaces each ${{ }} of text with its value in ctx.
func renderExprs(t *testing.T, text string, ctx map[string]any) string {
	t.Helper()
	return exprInText.ReplaceAllStringFunc(text, func(m string) string {
		v, err := evalExpr(m, ctx)
		if err != nil {
			t.Fatalf("evaluate %s: %v", m, err)
		}
		if v == nil {
			return ""
		}
		return fmt.Sprint(v)
	})
}

// gateStep returns CI Gate's step that judges the results.
func gateStep(t *testing.T, wf workflow) (env map[string]string, run string) {
	t.Helper()
	for _, st := range wf.Jobs[gateJob].Steps {
		if _, ok := st.Env["FULL_TIER"]; ok {
			return st.Env, st.Run
		}
	}
	t.Fatal("CI Gate has no step with a FULL_TIER env")
	return nil, ""
}

// runGate runs CI Gate's step as ci.yml has it, with the given job results
// and env overrides, and returns whether it passed and what it printed.
func runGate(t *testing.T, wf workflow, ctx map[string]any, results, override map[string]string) (bool, string) {
	t.Helper()
	ctx = withContext(ctx, nil)
	for name, r := range results {
		ctx["needs."+name+".result"] = r
	}
	ctx["env.CI_FULL_TIER"] = renderExprs(t, wf.Env["CI_FULL_TIER"], ctx)
	stepEnv, run := gateStep(t, wf)
	env := map[string]string{}
	for k, v := range stepEnv {
		env[k] = renderExprs(t, v, ctx)
	}
	for k, v := range override {
		env[k] = v
	}
	out, err := runStep(t, t.TempDir(), renderExprs(t, run, ctx), env)
	return err == nil, out
}

// runStep runs a step's script in dir as GitHub does (bash -e), with env
// alone beside PATH and HOME.
func runStep(t *testing.T, dir, script string, env map[string]string) (string, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "step.sh")
	if err := os.WriteFile(file, []byte(script), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-e", file)
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null"}
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestCIGatePassesEachEvent runs the gate on the results each kind of run
// gives when every job it starts succeeds.
func TestCIGatePassesEachEvent(t *testing.T) {
	wf := readCI(t)
	for _, ev := range ciEvents() {
		t.Run(ev.name, func(t *testing.T) {
			if ok, out := runGate(t, wf, ev.ctx, jobResults(t, wf, ev.ctx), nil); !ok {
				t.Errorf("CI Gate failed:\n%s", out)
			}
		})
	}
}

// TestCIGateJudgesEachSkip changes one job's result at a time.
func TestCIGateJudgesEachSkip(t *testing.T) {
	wf := readCI(t)
	events := ciEvents()
	short, labelled, unqueued, group := events[0], events[1], events[2], events[3]
	listed := slices.Concat(ownQueueTermJobs, fullTierJobs)

	// fails asserts that the gate fails and names the job.
	fails := func(t *testing.T, ev ciEvent, name, result string, override map[string]string) {
		t.Helper()
		results := jobResults(t, wf, ev.ctx)
		results[name] = result
		ok, out := runGate(t, wf, ev.ctx, results, override)
		if ok || !strings.Contains(out, "FAIL "+name+" ") {
			t.Errorf("%s, %s %s: passed %v, want a failure naming it:\n%s", ev.name, name, result, ok, out)
		}
	}
	for _, name := range listed {
		for _, result := range []string{"failure", "cancelled"} {
			fails(t, short, name, result, nil)
		}
		fails(t, group, name, "skipped", nil)
		fails(t, labelled, name, "skipped", nil)
	}
	for _, name := range ownQueueTermJobs {
		fails(t, short, name, "skipped", map[string]string{"SHORT_PR": ""})
		fails(t, unqueued, name, "skipped", nil)
	}
	for _, name := range shortPRJobs {
		// toolchain skips by design on a registry hit; here it was a miss.
		if name != gateJob {
			fails(t, short, name, "skipped", nil)
			fails(t, short, name, "failure", nil)
		}
	}
}

// TestCIGateShortPRUnset runs the gate with no SHORT_PR variable at all.
func TestCIGateShortPRUnset(t *testing.T) {
	wf := readCI(t)
	short := ciEvents()[0]
	env, _ := gateStep(t, wf)
	if got, want := condition(env["SHORT_PR"]), shortPR; got != want {
		t.Errorf("CI Gate SHORT_PR is %q, want %q", got, want)
	}
	delete(env, "SHORT_PR")
	if ok, out := runGate(t, wf, short.ctx, jobResults(t, wf, short.ctx), nil); ok || !strings.Contains(out, "FAIL coverage (skipped)") {
		t.Errorf("CI Gate without SHORT_PR passed %v, want a failure:\n%s", ok, out)
	}
}

// queueRunsBody matches the gate's queue_runs function.
var queueRunsBody = regexp.MustCompile(`(?ms)^queue_runs\(\) \{.*?^\}`)

// gateQueueRuns returns the jobs CI Gate's queue_runs function names.
func gateQueueRuns(gate job) []string {
	var names []string
	for _, st := range gate.Steps {
		for _, line := range strings.Split(queueRunsBody.FindString(st.Run), "\n") {
			pattern, _, ok := strings.Cut(strings.TrimSpace(line), ") return 0")
			if ok {
				names = append(names, strings.Split(pattern, "|")...)
			}
		}
	}
	return sorted(names)
}

// TestCIGateQueueRunsNamesTheQueueOnlyJobs holds queue_runs to the jobs
// whose if: leaves a short pull request run out and takes a ci:full one and a
// merge group in, by their conditions alone.
func TestCIGateQueueRunsNamesTheQueueOnlyJobs(t *testing.T) {
	wf := readCI(t)
	events := ciEvents()
	short, labelled, group := jobResults(t, wf, events[0].ctx), jobResults(t, wf, events[1].ctx), jobResults(t, wf, events[3].ctx)
	var want, own []string
	for name, j := range wf.Jobs {
		if short[name] == "skipped" && labelled[name] == "success" && group[name] == "success" {
			want = append(want, name)
		}
		if slices.Contains(andTerms(condition(j.If)), notShortPR) {
			own = append(own, name)
		}
	}
	if got := gateQueueRuns(wf.Jobs[gateJob]); !slices.Equal(got, sorted(want)) {
		t.Errorf("queue_runs names %v, want %v", got, sorted(want))
	}
	if !slices.Equal(sorted(own), sorted(ownQueueTermJobs)) {
		t.Errorf("the #3841 term is on %v, want %v", sorted(own), sorted(ownQueueTermJobs))
	}
}

// stepWithScript returns the one step of the job whose script contains marker.
func stepWithScript(t *testing.T, wf workflow, jobName, marker string) (cond, run string, env map[string]string) {
	t.Helper()
	found := 0
	for _, st := range wf.Jobs[jobName].Steps {
		if strings.Contains(st.Run, marker) {
			cond, run, env = st.If, st.Run, st.Env
			found++
		}
	}
	if found != 1 {
		t.Fatalf("%s has %d steps with %q, want 1", jobName, found, marker)
	}
	return cond, run, env
}

// TestShortPRStepsRunOnAShortRunOnly covers the two steps a short run adds:
// the unit tests, and make fmt-check, whose lint-gates job left the run.
func TestShortPRStepsRunOnAShortRunOnly(t *testing.T) {
	wf := readCI(t)
	for _, tc := range []struct{ job, marker string }{{"image", "make test-affected"}, {"lint", "make fmt-check"}} {
		cond, _, _ := stepWithScript(t, wf, tc.job, tc.marker)
		for i, ev := range ciEvents() {
			got, err := evalCondition(cond, withContext(ev.ctx, map[string]any{"matrix.part": "checks"}))
			if err != nil {
				t.Fatal(err)
			}
			if want := i == 0; got != want {
				t.Errorf("%s: %q runs %v, want %v", ev.name, tc.marker, got, want)
			}
		}
	}
	cond, _, _ := stepWithScript(t, wf, "image", "make test-affected")
	docs := withContext(ciEvents()[0].ctx, map[string]any{"needs.preflight.outputs.docs_only": "true"})
	if got, err := evalCondition(cond, docs); err != nil || got {
		t.Errorf("docs-only pull request: the unit test step runs %v (%v), want false", got, err)
	}
}

// TestUnitStepRunsTheSelection runs the unit test step with a stub in place
// of the container stage, which records the commands.
func TestUnitStepRunsTheSelection(t *testing.T) {
	wf := readCI(t)
	_, run, env := stepWithScript(t, wf, "image", "make test-affected")
	for _, name := range []string{"UNIT_SCOPE", "UNIT_PKGS", "UNIT_NESTED"} {
		if env[name] == "" {
			t.Errorf("the unit test step sets no %s", name)
		}
	}
	const all = "./..."
	cases := []struct {
		name, scope, pkgs, nested string
		wantPkgs                  string
		wantNested                bool
	}{
		{"scoped", "scoped", "./pkg/a ./cmd/b-c", "none", "./pkg/a ./cmd/b-c", false},
		{"scoped, sdk/go changed", "scoped", "./pkg/a", "test-sdk-go", "./pkg/a", true},
		{"an importer in sdk/go", "scoped", "./cmd/b ./sdk/go/client ./pkg/a", "none", "./cmd/b ./pkg/a", true},
		{"the root package of sdk/go", "scoped", "./pkg/a ./sdk/go", "none", "./pkg/a", true},
		{"sdk/go alone", "scoped", "./sdk/go/client ./sdk/go/acme", "none", "", true},
		{"a path that only starts like sdk/go", "scoped", "./sdk/gopher", "none", "./sdk/gopher", false},
		{"full", "full", all, "none", all, true},
		{"full scope with a list", "full", "./pkg/a", "none", all, true},
		{"no selection", "", "", "", all, true},
		{"scoped, no packages", "scoped", "", "none", all, true},
		{"scoped, a blank list", "scoped", "  ", "none", all, true},
		{"unknown scope", "partial", "./pkg/a", "none", all, true},
		{"a list the shell would read", "scoped", "./pkg/a';id;'", "none", all, true},
		{"a pattern the shell would expand", "scoped", "./pkg/*", "none", all, true},
		{"unknown nested target", "scoped", "./pkg/a", "clean", "./pkg/a", true},
	}
	for _, tc := range cases {
		for _, stubFails := range []string{"", "test-affected", "test-sdk-go"} {
			dir := t.TempDir()
			if err := os.Mkdir(filepath.Join(dir, "scripts"), 0o700); err != nil {
				t.Fatal(err)
			}
			stub := "#!/bin/bash\nprintf '%s\\n' \"$2\" >> calls\ncase $2 in *\"make ${STUB_FAILS:-nothing} \"*) exit 3;; esac\n"
			if err := os.WriteFile(filepath.Join(dir, "scripts", "in-toolchain-image.sh"), []byte(stub), 0o700); err != nil {
				t.Fatal(err)
			}
			out, err := runStep(t, dir, run, map[string]string{
				"TOOLCHAIN_IMAGE": "img", "GO_BUILD_TAGS": "t1 t2", "STUB_FAILS": stubFails,
				"UNIT_SCOPE": tc.scope, "UNIT_PKGS": tc.pkgs, "UNIT_NESTED": tc.nested,
			})
			data, readErr := os.ReadFile(filepath.Join(dir, "calls"))
			if readErr != nil {
				t.Fatalf("%s: no container stage ran: %v\n%s", tc.name, readErr, out)
			}
			calls := string(data)
			want := "make test-affected GO_BUILD_TAGS='t1 t2' AFFECTED_PKGS='" + tc.wantPkgs + "'\n"
			if tc.wantPkgs == "" {
				if strings.Contains(calls, "make test-affected") {
					t.Errorf("%s: make test-affected ran without a root package:\n%s", tc.name, calls)
				}
			} else if !strings.Contains(calls, want) {
				t.Errorf("%s: ran\n%swant %q", tc.name, calls, want)
			}
			if got := strings.Contains(calls, "make test-sdk-go "); got != tc.wantNested {
				t.Errorf("%s: test-sdk-go ran %v, want %v", tc.name, got, tc.wantNested)
			}
			wantFail := stubFails == "test-affected" && tc.wantPkgs != "" || stubFails == "test-sdk-go" && tc.wantNested
			if (err != nil) != wantFail {
				t.Errorf("%s, failing %q: step error %v, want an error: %v", tc.name, stubFails, err, wantFail)
			}
		}
	}
}

// gitIn runs git in dir with a fixed identity and no user configuration.
func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// stepOutput returns the last value a step wrote for key to its output file.
func stepOutput(t *testing.T, file, key string) (string, bool) {
	t.Helper()
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	value, found := "", false
	for _, line := range strings.Split(string(data), "\n") {
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			value, found = v, true
		}
	}
	return value, found
}

// TestPreflightNamesTheNestedUnitTarget runs preflight's diff step on one
// changed file at a time and reads unit_nested, a fixed name in every case.
func TestPreflightNamesTheNestedUnitTarget(t *testing.T) {
	wf := readCI(t)
	_, run, _ := stepWithScript(t, wf, scheduleGuardJob, "unit_nested=")
	for _, tc := range []struct{ file, base, event, want string }{
		{"sdk/go/client.go", "", "pull_request", "test-sdk-go"},
		{"sdk/go/ü.go", "", "pull_request", "test-sdk-go"},
		{"sdk/go/a\"b.go", "", "pull_request", "test-sdk-go"},
		{"pkg/a/a.go", "", "pull_request", "none"},
		{"pkg/sdk/go/a.go", "", "pull_request", "none"},
		{"go.mod", "", "pull_request", "test-sdk-go"},
		{"Makefile", "", "pull_request", "test-sdk-go"},
		{".github/workflows/ci.yml", "", "pull_request", "test-sdk-go"},
		{"pkg/a/a.go", "0123456789012345678901234567890123456789", "pull_request", "test-sdk-go"},
		{"pkg/a/a.go", "", "merge_group", "test-sdk-go"},
	} {
		dir := t.TempDir()
		gitIn(t, dir, "init", "-q")
		gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "base")
		base := gitIn(t, dir, "rev-parse", "HEAD")
		path := filepath.Join(dir, tc.file)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("x\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		gitIn(t, dir, "add", "-A")
		gitIn(t, dir, "commit", "-q", "-m", "change")
		if tc.base != "" {
			base = tc.base
		}
		output := filepath.Join(t.TempDir(), "output")
		env := map[string]string{
			"BASE": base, "HEAD": gitIn(t, dir, "rev-parse", "HEAD"), "EVENT": tc.event,
			"MERGE_QUEUE": "true", "GITHUB_OUTPUT": output,
		}
		for k, v := range wf.Env {
			if !strings.Contains(v, "${{") {
				env[k] = v
			}
		}
		env["CI_FULL_TIER"] = "false"
		if out, err := runStep(t, dir, run, env); err != nil {
			t.Fatalf("%s: %v\n%s", tc.file, err, out)
		}
		if got, _ := stepOutput(t, output, "unit_nested"); got != tc.want {
			t.Errorf("%s (%s, base %q): unit_nested %q, want %q", tc.file, tc.event, tc.base, got, tc.want)
		}
	}
}

// TestShortPRKnowsEveryNestedModule fails when the repository gains a Go
// module that preflight's unit_nested, the unit test step and the import
// graph's listing do not know.
func TestShortPRKnowsEveryNestedModule(t *testing.T) {
	var modules []string
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && slices.Contains([]string{".git", "node_modules", "vendor", "testdata", "build"}, d.Name()) {
			return fs.SkipDir
		}
		if d.Name() == "go.mod" {
			rel, err := filepath.Rel(repoRoot, filepath.Dir(path))
			if err != nil {
				return err
			}
			modules = append(modules, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{".", "sdk/go"}; !slices.Equal(sorted(modules), want) {
		t.Errorf("Go modules %v, want %v: give a new one its make target in ci.yml's unit_nested and unit test step, and add it to scripts/ci-affected-golist.py", sorted(modules), want)
	}
	script, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "ci-affected-golist.py"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(script), "\nMODULES = (\".\", \"sdk/go\")\n") {
		t.Error("scripts/ci-affected-golist.py does not list both modules in MODULES")
	}
}

// TestMergeQueueProofReadsNothing runs the proof step for a merge group: with
// no job in MQ_PROOF_JOBS it proves none and calls no API.
func TestMergeQueueProofReadsNothing(t *testing.T) {
	wf := readCI(t)
	_, run, stepEnv := stepWithScript(t, wf, scheduleGuardJob, "mq_skip=$SKIP")
	group := ciEvents()[3].ctx
	dir, bin := t.TempDir(), t.TempDir()
	gitIn(t, dir, "init", "-q")
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", "base")
	called := filepath.Join(bin, "called")
	if err := os.WriteFile(filepath.Join(bin, "curl"), []byte("#!/bin/sh\necho x >> "+called+"\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(bin, "output")
	env := map[string]string{
		"EVENT": "merge_group", "SERVER": "https://github.com",
		"MQ_REF":      "refs/heads/gh-readonly-queue/main/pr-7-0123456789abcdef0123456789abcdef01234567",
		"GH_RUNS_API": "https://api.invalid/runs", "GH_REPO_API": "https://api.invalid", "JOB_TOKEN": "x",
		"MQ_PROOF_JOBS": renderExprs(t, stepEnv["MQ_PROOF_JOBS"], group),
		"MQ_SCOPE_JOBS": renderExprs(t, stepEnv["MQ_SCOPE_JOBS"], group),
		"RUNNER_TEMP":   bin, "GITHUB_OUTPUT": output, "PATH": bin + ":" + os.Getenv("PATH"),
	}
	out, err := runStep(t, dir, run, env)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, key := range []string{"mq_skip", "mq_proof"} {
		if got, ok := stepOutput(t, output, key); !ok || got != "" {
			t.Errorf("%s=%q (written %v), want it written empty", key, got, ok)
		}
	}
	if _, err := os.Stat(called); err == nil {
		t.Errorf("the proof step called the API with no job to prove:\n%s", out)
	}
}

// TestAffectedPkgsSelection reads the package list make test-affected runs.
func TestAffectedPkgsSelection(t *testing.T) {
	list := func(selection string) []string {
		return nonEmptyLines(runGoTestPkgsMake(t, "-s", "affected-pkgs",
			"COVERAGE_SHARD_DIR="+t.TempDir(), "AFFECTED_PKGS="+selection))
	}
	const module = "github.com/jeremyhahn/go-xkms/"
	if got, want := list("./internal/buildgates ./pkg/tpm2"), []string{module + "internal/buildgates", module + "pkg/tpm2"}; !slices.Equal(got, want) {
		t.Errorf("selection lists %v, want %v", got, want)
	}
	all := list("")
	if len(all) < 100 || !slices.Contains(all, module+"internal/buildgates") {
		t.Fatalf("no selection lists %d packages, want the whole module", len(all))
	}
	// A selection that names no package of the module runs everything.
	for _, selection := range []string{"./...", "./docs"} {
		if got := list(selection); !slices.Equal(got, all) {
			t.Errorf("selection %q lists %d packages, want all %d", selection, len(got), len(all))
		}
	}
}

// TestAffectedTargetMatchesTheShards holds make test-affected to the coverage
// shards' test flags and environment, the hardware guard included.
func TestAffectedTargetMatchesTheShards(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	mk := string(data)
	exports := func(target string) []string {
		var out []string
		for _, line := range strings.Split(mk, "\n") {
			targets, export, ok := strings.Cut(line, ": export ")
			if ok && slices.Contains(strings.Fields(targets), target) {
				out = append(out, export)
			}
		}
		return sorted(out)
	}
	want := exports("coverage-unit-shard")
	if !slices.Contains(want, "XKMS_DENY_HARDWARE_TPM := 1") {
		t.Fatalf("coverage-unit-shard exports %v, want the hardware guard among them", want)
	}
	if got := exports("test-affected"); !slices.Equal(got, want) {
		t.Errorf("test-affected exports %v, want %v", got, want)
	}
	flags := func(target string) string {
		out := runGoTestPkgsMake(t, "-n", target)
		m := regexp.MustCompile(`go test (-v -race -timeout \S+ -tags="[^"]*")`).FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("make -n %s runs no go test -race:\n%s", target, out)
		}
		return m[1]
	}
	if got, want := flags("test-affected"), flags("coverage-unit-shard"); got != want {
		t.Errorf("test-affected runs go test %s, want %s", got, want)
	}
}
