package buildgates

// SPEC row pkcs11-optee-token (#4147), slice optee-machine: the PKCS#11
// backend runs against OP-TEE's own token on an emulated machine. The machine
// comes built in go-enclave's fixture image; the CI job pkcs11-optee boots it
// through `make integration-test-pkcs11-optee`.

import (
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	opteeTarget = "integration-test-pkcs11-optee"
	opteeJob    = "pkcs11-optee"
	opteeRunner = "scripts/pkcs11-optee.sh"
	opteeSelect = "scripts/pkcs11-optee-selected.sh"
	opteeImage  = "ghcr.io/jeremyhahn/go-enclave-optee-fixture"
)

// opteePin is the one form the image may be named in: its repository and a
// digest, no tag.
var opteePin = regexp.MustCompile(`^` + regexp.QuoteMeta(opteeImage) + `@sha256:[0-9a-f]{64}$`)

// opteeRepoFile returns a file of the repository.
func opteeRepoFile(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, rel))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestPKCS11OPTEE_ImageIsPinnedByDigest(t *testing.T) {
	var pin string
	for line := range strings.Lines(opteeRepoFile(t, "scripts/tool-pins.sh")) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "OPTEE_FIXTURE_IMAGE="); ok {
			if pin != "" {
				t.Fatal("scripts/tool-pins.sh pins OPTEE_FIXTURE_IMAGE twice")
			}
			pin = v
		}
	}
	if !opteePin.MatchString(pin) {
		t.Fatalf("OPTEE_FIXTURE_IMAGE is %q, want %s", pin, opteePin)
	}

	cmd := exec.Command("make", "-n", "--no-print-directory", "-C", repoRoot, opteeTarget)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", opteeTarget, err, out)
	}
	recipe := string(out)
	for _, want := range []string{
		pin,
		"GOOS=linux GOARCH=arm64 CGO_ENABLED=1",
		"-tags='integration pkcs11 optee'",
		"./test/integration/pkcs11/optee",
		opteeRunner,
	} {
		if !strings.Contains(recipe, want) {
			t.Errorf("make %s lacks %q:\n%s", opteeTarget, want, recipe)
		}
	}
	// ci_teardown_test.go asks no teardown of the job, because the target
	// leaves nothing behind.
	if strings.Count(recipe, "docker ") != 1 || !strings.Contains(recipe, "docker run --rm ") {
		t.Errorf("make %s must start one container that removes itself, and no stack:\n%s", opteeTarget, recipe)
	}
	if n := strings.Count(recipe, opteeImage); n != 1 {
		t.Errorf("make %s names the fixture image %d times, want once, by its pin", opteeTarget, n)
	}

	// The job goes through the target, so it cannot run another image.
	ci := readCIText(t)
	if strings.Contains(ci, opteeImage) {
		t.Errorf("ci.yml names %s itself; the pin is in scripts/tool-pins.sh", opteeImage)
	}
	j, ok := parseWorkflow(t, []byte(ci)).Jobs[opteeJob]
	if !ok {
		t.Fatalf("ci.yml has no job %s", opteeJob)
	}
	ran := false
	for _, step := range j.Steps {
		if strings.TrimSpace(step.Run) == "make "+opteeTarget && step.If == "" {
			ran = true
		}
	}
	if !ran {
		t.Errorf("job %s has no unconditional step `make %s`", opteeJob, opteeTarget)
	}
}

func TestPKCS11OPTEE_PathsSelectTheJob(t *testing.T) {
	for _, tc := range []struct {
		name     string
		event    string
		files    []string
		want     string
		docsPush []string // the second argument, when the case gives one
	}{
		{"the backend", "pull_request", []string{"README.md", "pkg/backend/pkcs11/session_pool.go"}, "true", nil},
		{"a package under the backend", "pull_request", []string{"pkg/backend/pkcs11/sub/x.go"}, "true", nil},
		{"the suite", "pull_request", []string{"test/integration/pkcs11/optee/token_test.go"}, "true", nil},
		{"the golden file", "pull_request", []string{"test/integration/pkcs11/optee/testdata/mechanisms.golden"}, "true", nil},
		{"the runner", "pull_request", []string{opteeRunner}, "true", nil},
		{"the selection", "pull_request", []string{opteeSelect}, "true", nil},
		{"the image pin", "pull_request", []string{"scripts/tool-pins.sh"}, "true", nil},
		{"the target", "pull_request", []string{"Makefile"}, "true", nil},
		{"the build tags", "pull_request", []string{"scripts/go-build-tags.mk"}, "true", nil},
		{"the compiler's installation", "pull_request", []string{".github/scripts/apt-deps.sh"}, "true", nil},
		{"the disk's release", "pull_request", []string{"scripts/ci-free-disk.sh"}, "true", nil},
		{"the address masks", "pull_request", []string{"scripts/ci-mask-lan.sh"}, "true", nil},
		{"a script the job does not run", "pull_request", []string{"scripts/ci-registry.sh", ".github/scripts/make-gates-test.sh"}, "false", nil},
		{"a dependency", "pull_request", []string{"go.mod", "go.sum"}, "false", nil},
		{"the workflow", "pull_request", []string{".github/workflows/ci.yml"}, "true", nil},
		{"another backend", "pull_request", []string{"pkg/backend/tpm2/tpm2.go", "docs/SPEC.md"}, "false", nil},
		{"the SoftHSM suite", "pull_request", []string{"test/integration/pkcs11/pkcs11_test.go"}, "false", nil},
		{"a name that only starts alike", "pull_request", []string{"pkg/backend/pkcs11x/a.go", "tools/Makefile"}, "false", nil},
		{"a diff that could not be read", "pull_request", nil, "true", nil},
		{"a push to main", "push", nil, "true", nil},
		{"a push to main that is not documentation only", "push", nil, "true", []string{"false"}},
		{"a push to main of documentation only", "push", nil, "false", []string{"true"}},
		{"the nightly run", "schedule", nil, "true", nil},
		{"the nightly run, whatever the push flag", "schedule", nil, "true", []string{"true"}},
		{"a dispatch", "workflow_dispatch", nil, "true", []string{"false"}},
		{"the backend, whatever the push flag", "pull_request", []string{"pkg/backend/pkcs11/session_pool.go"}, "true", []string{"true"}},
		{"a merge group", "merge_group", []string{"pkg/backend/pkcs11/session_pool.go"}, "false", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command(opteeSelect)
			cmd.Dir = repoRoot
			cmd.Args = append(cmd.Args, tc.event)
			cmd.Args = append(cmd.Args, tc.docsPush...)
			// The workflow prints the names with a trailing newline, so an
			// unreadable diff is one empty line.
			cmd.Stdin = strings.NewReader(strings.Join(tc.files, "\n") + "\n")
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("%s %s: %v\n%s", opteeSelect, tc.event, err, out)
			}
			if got := strings.TrimSpace(string(out)); got != tc.want {
				t.Errorf("%s %q with %q selected %s, want %s", tc.event, tc.docsPush, tc.files, got, tc.want)
			}
		})
	}

	for _, args := range [][]string{
		nil, {""}, {"push", ""}, {"push", "yes"}, {"pull_request", "TRUE"}, {"push", "true", "true"},
	} {
		cmd := exec.Command(opteeSelect)
		cmd.Dir = repoRoot
		cmd.Args = append(cmd.Args, args...)
		out, err := cmd.CombinedOutput()
		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.HasPrefix(string(out), "usage: ") {
			t.Errorf("%s %q: %v, %q; want status 2 and the usage", opteeSelect, args, err, out)
		}
	}

	// The answer reaches the job: preflight asks the script, runs the job
	// when the script fails, and the job reads that output. TestCIGateTiers...
	// checks the rest of the job's condition.
	ci := readCIText(t)
	ask := opteeSelect + ` "$EVENT" "$docs_push") || pkcs11_optee=true`
	call := strings.Index(ci, ask)
	if call < 0 {
		t.Errorf("ci.yml's preflight lacks %q", ask)
	} else if last := strings.LastIndex(ci, " docs_push=true "); last < 0 || last > call {
		t.Errorf("ci.yml's preflight sets docs_push after it calls %s", opteeSelect)
	}
	j := parseWorkflow(t, []byte(ci)).Jobs[opteeJob]
	if !slices.Contains(j.Needs, "preflight") {
		t.Errorf("job %s does not need preflight", opteeJob)
	}
	if want := "needs.preflight.outputs.pkcs11_optee != 'false'"; !strings.Contains(condition(j.If), want) {
		t.Errorf("job %s's if: is %q, want it to hold %q", opteeJob, condition(j.If), want)
	}
}

// opteeGateLine starts the line of CI Gate's script that judges the job.
const opteeGateLine = "check " + opteeJob + " "

// opteeNeedResult matches a job's result as the gate's script names it.
var opteeNeedResult = regexp.MustCompile(`\$\{\{ needs\.([A-Za-z0-9_-]+)\.result \}\}`)

// opteeGateScript is CI Gate's script with the OP-TEE job skipped and every
// other job passed.
func opteeGateScript(t *testing.T, ci string) string {
	t.Helper()
	script := ""
	for _, step := range parseWorkflow(t, []byte(ci)).Jobs[gateJob].Steps {
		if strings.Contains(step.Run, opteeGateLine) {
			script = step.Run
		}
	}
	if script == "" {
		t.Fatalf("%s has no line %q", gateJob, opteeGateLine)
	}
	return opteeNeedResult.ReplaceAllStringFunc(script, func(ref string) string {
		if opteeNeedResult.FindStringSubmatch(ref)[1] == opteeJob {
			return "skipped"
		}
		return "success"
	})
}

// opteeGateProblems runs CI Gate's script with the OP-TEE job skipped and
// every other job passed, and lists each run it judges wrongly: the skip
// passes only where the selector answered false.
func opteeGateProblems(t *testing.T, ci string) []string {
	t.Helper()
	script := opteeGateScript(t, ci)
	proven := []string{"SCHEDULE_GUARD=proven", "PROOF=7"}
	queued := []string{"QUEUE=true", "MQ_PROOF=7", "MQ_SKIP=," + opteeJob + ","}

	var problems []string
	for _, tc := range []struct {
		name               string
		pull, docs, picked string
		pass               bool
		env                []string // replaces the values below
	}{
		{"a docs-only push the selector declined", "false", "true", "false", true, nil},
		{"a docs-only push the selector chose", "false", "true", "true", false, nil},
		{"another push", "false", "false", "true", false, nil},
		{"a pull request the selector declined", "true", "false", "false", true, nil},
		{"a pull request the selector chose", "true", "false", "true", false, nil},
		{"a push with a proven tree the selector declined", "false", "true", "false", true, proven},
		{"a push with a proven tree the selector chose", "false", "false", "true", false, proven},
		{"a merge group with a proven job the selector declined", "false", "false", "false", true, queued},
		{"a merge group with a proven job the selector chose", "false", "false", "true", false, queued},
	} {
		cmd := exec.Command("bash", "-e", "-c")
		cmd.Args = append(cmd.Args, script)
		cmd.Env = append([]string{
			"PATH=" + os.Getenv("PATH"),
			"PULL=" + tc.pull, "DIFF_EVENT=" + tc.pull, "DOCS_PUSH=" + tc.docs, "DOCS_ONLY=" + tc.docs, "OPTEE_SEL=" + tc.picked,
			"FULL_TIER=true", "NIGHTLY=false", "DRAFT=false", "SCHEDULE=false", "SCHEDULE_GUARD=run", "PROOF=",
			"LINT_GATES_SEL=true", "INTEGRATION_SEL=true", "CODE_SEL=true", "GO_SEL=true", "IT_NONE=false",
			"QUEUE=false", "MQ_SKIP=", "MQ_PROOF=", "TOOLCHAIN_HIT=false", "RUNNER_DOCKER=", "SERVER_URL=https://github.com",
		}, tc.env...)
		out, err := cmd.CombinedOutput()
		verdict := "FAIL " + opteeJob + " (skipped)"
		if tc.pass {
			verdict = "SKIP " + opteeJob + " (the preflight did not select it"
		}
		if (err == nil) != tc.pass || !strings.Contains(string(out), verdict) {
			problems = append(problems, fmt.Sprintf("%s: the gate gave %v, want pass %t and %q:\n%s", tc.name, err, tc.pass, verdict, out))
		}
	}
	return problems
}

func TestPKCS11OPTEE_GateAcceptsOnlyTheSelectorsSkip(t *testing.T) {
	ci := readCIText(t)
	for _, p := range opteeGateProblems(t, ci) {
		t.Error(p)
	}

	// The ways back to a skip the selector did not decide.
	for _, tc := range []struct {
		name, old, new string
		problems       func(broken string) []string
		want           string
	}{
		{
			"the gate's docs-only branch takes the paths tier",
			"^(once|code|scoped|full|sweep)$", "^(once|code|scoped|full|sweep|paths)$",
			func(broken string) []string { return opteeGateProblems(t, broken) },
			"a docs-only push the selector chose: ",
		},
		{
			"the gate's tree proof takes the paths tier",
			"^(nightly|paths)$", "^nightly$",
			func(broken string) []string { return opteeGateProblems(t, broken) },
			"a push with a proven tree the selector chose: ",
		},
		{
			"the gate's merge queue proof takes the paths tier",
			`[ "$3" != paths ] && mqproven "$1"`, `mqproven "$1"`,
			func(broken string) []string { return opteeGateProblems(t, broken) },
			"a merge group with a proven job the selector chose: ",
		},
		{
			"the job skips on a tree proof",
			"(" + verdictRun + " || needs.preflight.outputs.verdict == 'proven')", verdictRun,
			func(broken string) []string { return tierProblems(parseWorkflow(t, []byte(broken))) },
			opteeJob + " is tagged paths but its if:",
		},
		{
			"the job skips on docs_push itself",
			"needs.preflight.outputs.pkcs11_optee != 'false' }}", "needs.preflight.outputs.pkcs11_optee != 'false' && " + docsPushSkip + " }}",
			func(broken string) []string { return tierProblems(parseWorkflow(t, []byte(broken))) },
			opteeJob + " is tagged paths but its if:",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(ci, tc.old) {
				t.Fatalf("ci.yml has no %q to replace", tc.old)
			}
			problems := tc.problems(strings.ReplaceAll(ci, tc.old, tc.new))
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, tc.want) }) {
				t.Errorf("got %q, want a problem that starts with %q", problems, tc.want)
			}
		})
	}
}

// opteePush is a push to main: a clone as actions/checkout leaves it, one
// commit deep, the commit main was at before the push, and the push's last.
type opteePush struct {
	dir, before, sha string
}

// newOPTEEPush pushes a change to each named file, in order and each a commit
// of its own, onto a commit that holds the repository's selector.
func newOPTEEPush(t *testing.T, changed ...string) opteePush {
	t.Helper()
	root := t.TempDir()
	origin, clone := filepath.Join(root, "origin"), filepath.Join(root, "clone")
	git := func(args ...string) string {
		t.Helper()
		args = append([]string{
			"-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false",
			"-c", "init.defaultBranch=main", "-c", "core.hooksPath=/dev/null",
		}, args...)
		cmd := exec.Command("git")
		cmd.Args = append(cmd.Args, args...)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + root, "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %q: %v\n%s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	commit := func(name, body string, mode os.FileMode) string {
		t.Helper()
		file := filepath.Join(origin, name)
		if err := os.MkdirAll(filepath.Dir(file), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		git("-C", origin, "add", "-A")
		git("-C", origin, "commit", "-q", "-m", "change "+name)
		return git("-C", origin, "rev-parse", "HEAD")
	}
	git("init", "-q", origin)
	git("-C", origin, "config", "uploadpack.allowAnySHA1InWant", "true")
	p := opteePush{dir: clone}
	p.before = commit(opteeSelect, opteeRepoFile(t, opteeSelect), 0o700)
	for _, name := range changed {
		p.sha = commit(name, "changed\n", 0o600)
	}
	git("clone", "-q", "--depth=1", "file://"+origin, clone)
	return p
}

// opteeWorkflow is the part of ci.yml that carries the selector's answer.
type opteeWorkflow struct {
	Env  map[string]string `yaml:"env"`
	Jobs map[string]struct {
		If      string            `yaml:"if"`
		Outputs map[string]string `yaml:"outputs"`
		Steps   []struct {
			ID  string            `yaml:"id"`
			Env map[string]string `yaml:"env"`
			Run string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// publish runs preflight's diff step on the push and returns the context the
// later jobs read: the workflow's env, and as needs.preflight.outputs.* what
// preflight's outputs: make of the step's. An output nobody wrote is absent,
// and pushEval refuses the expression that reads it.
func (p opteePush) publish(t *testing.T, wf opteeWorkflow) map[string]any {
	t.Helper()
	ctx := map[string]any{
		"github.event_name": "push", "github.ref": "refs/heads/main", "github.ref_name": "main",
		"github.head_ref": "", "github.base_ref": "", "github.repository": "owner/repo", "github.workflow": "CI",
		"github.server_url": "https://github.com", "github.token": "token",
		"github.event.before": p.before, "github.sha": p.sha, "vars.CI_MERGE_QUEUE": "true",
	}
	outDir := t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH"), "GITHUB_OUTPUT=" + filepath.Join(outDir, "github_output"), "GITHUB_SERVER_URL=https://github.com"}
	workflowEnv := map[string]any{}
	for k, v := range wf.Env {
		if !strings.Contains(v, "${{") {
			workflowEnv["env."+k] = v
			env = append(env, k+"="+v)
			continue
		}
		// An entry this context cannot evaluate is one the step does not read.
		if r, err := pushEval(v, ctx); err == nil {
			workflowEnv["env."+k] = pushString(r)
			env = append(env, k+"="+pushString(r))
		}
	}
	maps.Copy(ctx, workflowEnv)

	pre := wf.Jobs[scheduleGuardJob]
	ran := false
	for _, step := range pre.Steps {
		if step.ID != "diff" {
			continue
		}
		ran = true
		for k, v := range step.Env {
			r, err := pushEval(v, ctx)
			if err != nil {
				t.Fatalf("preflight's diff step, env %s: %v", k, err)
			}
			env = append(env, k+"="+pushString(r))
		}
		cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c")
		cmd.Args = append(cmd.Args, step.Run)
		cmd.Dir, cmd.Env = p.dir, env
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("preflight's diff step: %v\n%s", err, b)
		}
	}
	if !ran {
		t.Fatal("preflight has no step diff")
	}
	written, err := fs.ReadFile(os.DirFS(outDir), "github_output")
	if err != nil {
		t.Fatal(err)
	}
	steps := map[string]any{}
	for line := range strings.Lines(string(written)) {
		if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok {
			steps["steps.diff.outputs."+k] = v
		}
	}
	for name, expr := range pre.Outputs {
		if v, err := pushEval(expr, steps); err == nil {
			ctx["needs.preflight.outputs."+name] = pushString(v)
		}
	}
	return ctx
}

// opteePublishedProblems takes what preflight publishes on a push through the
// job's if: and CI Gate's env into the gate's script, with and without a tree
// proof, and lists each step that does not follow the selector.
func opteePublishedProblems(t *testing.T, ci string, p opteePush, selected bool) []string {
	t.Helper()
	var wf opteeWorkflow
	if err := yaml.Unmarshal([]byte(ci), &wf); err != nil {
		t.Fatal(err)
	}
	var problems []string
	problem := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }

	ctx := p.publish(t, wf)
	if got, want := ctx["needs.preflight.outputs.pkcs11_optee"], strconv.FormatBool(selected); got != want {
		problem("preflight publishes pkcs11_optee %v, want %s", got, want)
	}
	script := opteeGateScript(t, ci)
	for verdict, proof := range map[string]string{"run": "", "proven": "7"} {
		ctx := maps.Clone(ctx)
		maps.Copy(ctx, map[string]any{
			"needs.preflight.outputs.verdict": verdict, "needs.preflight.outputs.proof": proof,
			"needs.preflight.outputs.mq_skip": "", "needs.preflight.outputs.mq_proof": "",
			"needs.preflight.outputs.toolchain_hit": "true", "needs.preflight.outputs.runner_docker": "",
		})
		if v, err := pushEval(wf.Jobs[opteeJob].If, ctx); err != nil {
			problem("verdict %s: the job's if: %v", verdict, err)
		} else if pushTruthy(v) != selected {
			problem("verdict %s: the job's if: is %t, want %t", verdict, pushTruthy(v), selected)
		}

		env := []string{"PATH=" + os.Getenv("PATH")}
		for _, step := range wf.Jobs[gateJob].Steps {
			if !strings.Contains(step.Run, opteeGateLine) {
				continue
			}
			for k, v := range step.Env {
				r, err := pushEval(v, ctx)
				if err != nil {
					problem("verdict %s: CI Gate's %s: %v", verdict, k, err)
				}
				env = append(env, k+"="+pushString(r))
			}
		}
		cmd := exec.Command("bash", "-e", "-c")
		cmd.Args = append(cmd.Args, script)
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); (err != nil) != selected {
			problem("verdict %s: the gate gave %v for the skipped job, want a failure: %t\n%s", verdict, err, selected, out)
		}
	}
	return problems
}

func TestPKCS11OPTEE_PreflightsAnswerReachesJobAndGate(t *testing.T) {
	ci := readCIText(t)
	docs := newOPTEEPush(t, "docs/a.md")
	for _, p := range opteePublishedProblems(t, ci, docs, false) {
		t.Errorf("a documentation-only push: %s", p)
	}
	code := newOPTEEPush(t, "pkg/a.go")
	for _, p := range opteePublishedProblems(t, ci, code, true) {
		t.Errorf("a push with code: %s", p)
	}
	codeThenDocs := newOPTEEPush(t, "pkg/a.go", "docs/a.md")
	for _, p := range opteePublishedProblems(t, ci, codeThenDocs, true) {
		t.Errorf("a push with code, then documentation: %s", p)
	}

	for _, tc := range []struct{ name, old, new string }{
		{"the step writes another name", `echo "pkcs11_optee=$pkcs11_optee"`, `echo "optee=$pkcs11_optee"`},
		{"preflight publishes another name", "      pkcs11_optee: ${{", "      optee: ${{"},
		{"preflight publishes another output", "steps.diff.outputs.pkcs11_optee", "steps.diff.outputs.optee"},
		{"the gate reads another name", "OPTEE_SEL: ${{ needs.preflight.outputs.pkcs11_optee", "OPTEE_SEL: ${{ needs.preflight.outputs.optee"},
		{"the job reads another name", "draft && needs.preflight.outputs.pkcs11_optee", "draft && needs.preflight.outputs.optee"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if n := strings.Count(ci, tc.old); n != 1 {
				t.Fatalf("ci.yml has %q %d times, want once", tc.old, n)
			}
			if len(opteePublishedProblems(t, strings.Replace(ci, tc.old, tc.new, 1), docs, false)) == 0 {
				t.Error("no problem reported")
			}
		})
	}

	t.Run("the step reads the last commit alone", func(t *testing.T) {
		const whole = `git diff --name-only --no-renames "$BEFORE" "$PUSH_SHA"`
		// The clone is one commit deep, so the parent is fetched first.
		const last = `git fetch -q --no-tags --depth=2 origin "$PUSH_SHA" && git diff --name-only --no-renames "$PUSH_SHA^" "$PUSH_SHA"`
		if n := strings.Count(ci, whole); n != 1 {
			t.Fatalf("ci.yml has %q %d times, want once", whole, n)
		}
		broken := strings.Replace(ci, whole, last, 1)
		// A push of one commit does not show the fault.
		for _, p := range slices.Concat(opteePublishedProblems(t, broken, docs, false), opteePublishedProblems(t, broken, code, true)) {
			t.Errorf("a push of one commit: %s", p)
		}
		problems := opteePublishedProblems(t, broken, codeThenDocs, true)
		for _, want := range []string{
			"preflight publishes pkcs11_optee false, want true",
			"verdict run: the gate gave <nil> for the skipped job",
			"verdict proven: the gate gave <nil> for the skipped job",
		} {
			if !slices.ContainsFunc(problems, func(p string) bool { return strings.HasPrefix(p, want) }) {
				t.Errorf("got %q, want a problem that starts with %q", problems, want)
			}
		}
	})
}

// opteeFixture is a stand-in for the fixture image: a checkout whose Makefile
// answers optee-pin, and optee-run with a console and a status the test sets.
type opteeFixture struct {
	checkouts, cache, program string
}

func newOPTEEFixture(t *testing.T, console, status string) opteeFixture {
	t.Helper()
	dir := t.TempDir()
	f := opteeFixture{
		checkouts: filepath.Join(dir, "checkouts"),
		cache:     filepath.Join(dir, "cache"),
		program:   filepath.Join(dir, "a.test"),
	}
	// optee-run refuses a share without the program, and writes down the
	// guest's command. The override is mk/optee.mk's own: make leaves a $ in
	// the command alone.
	write := map[string]string{
		filepath.Join(f.checkouts, "v1", "Makefile"): "override OPTEE_GUEST_CMD := $(value OPTEE_GUEST_CMD)\n" +
			"export OPTEE_GUEST_CMD\n\n" +
			"optee-pin:\n\t@echo 9.9.9\n\n" +
			"optee-run:\n" +
			"\t@test -x \"$(OPTEE_SHARE)/pkcs11-optee.test\" && test -f \"$(OPTEE_SHARE)/run.sh\"\n" +
			"\t@printf 'guest command: %s\\n' \"$$OPTEE_GUEST_CMD\"\n" +
			"\t@cat ../../console\n" +
			"\t@exit " + status + "\n",
		filepath.Join(dir, "console"):                    console,
		filepath.Join(f.cache, "9.9.9", ".tfw-built-ta"): "",
		f.program: "#!/bin/sh\n",
	}
	for name, body := range write {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

// run starts the runner on the stand-in and returns its output and status.
func (f opteeFixture) run(t *testing.T, args ...string) (string, int) {
	t.Helper()
	cmd := exec.Command(opteeRunner)
	cmd.Dir = repoRoot
	cmd.Args = append(cmd.Args, f.program)
	cmd.Args = append(cmd.Args, args...)
	cmd.Env = append(os.Environ(), "OPTEE_CHECKOUTS="+f.checkouts, "OPTEE_CACHE="+f.cache, "TMPDIR="+t.TempDir())
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(out), 0
	case errors.As(err, &exit):
		return string(out), exit.ExitCode()
	default:
		t.Fatalf("%s: %v", opteeRunner, err)
		return "", 0
	}
}

// passingConsole is a serial console: every line ends with a carriage return.
const passingConsole = "[    1.0] Booting Linux\r\n=== RUN   TestA\r\n--- PASS: TestA (0.10s)\r\nPASS\r\n"

func TestPKCS11OPTEE_RunnerPassesOnlyATestRun(t *testing.T) {
	for _, tc := range []struct {
		name    string
		console string
		status  string
		want    string // the refusal; empty for a pass
	}{
		{"the tests pass", passingConsole, "0", ""},
		{"a test fails in the guest", "--- FAIL: TestA (0.10s)\r\nFAIL\r\n", "1", "failed with status"},
		{"the status is lost", "--- FAIL: TestA (0.10s)\r\nFAIL\r\n", "0", "shows a failed test"},
		{"a subtest fails and the status is lost", "--- PASS: TestB (0.10s)\r\n    --- FAIL: TestA/x (0.10s)\r\nPASS\r\n", "0", "shows a failed test"},
		{"the machine stops after the tests", passingConsole, "3", "failed with status"},
		{"the console has no summary line", "[    1.0] Booting Linux\r\n--- PASS: TestA (0.10s)\r\n", "0", "no summary line"},
		{"the program runs no test", "testing: warning: no tests to run\r\nPASS\r\n", "0", "ran no test"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, status := newOPTEEFixture(t, tc.console, tc.status).run(t)
			if tc.want == "" {
				if status != 0 || !strings.Contains(out, "the tests passed on OP-TEE 9.9.9") {
					t.Errorf("status %d, want 0 and the release that ran:\n%s", status, out)
				}
				return
			}
			if status != 1 || !strings.Contains(out, tc.want) {
				t.Errorf("status %d, want 1 and %q:\n%s", status, tc.want, out)
			}
		})
	}
}

func TestPKCS11OPTEE_RunnerQuotesTheTestFlags(t *testing.T) {
	out, status := newOPTEEFixture(t, passingConsole, "0").run(t, "-test.run", "^(TestA|Test'B)$")
	if status != 0 {
		t.Fatalf("status %d:\n%s", status, out)
	}
	if want := `guest command: sh /mnt/host/run.sh -test.v '-test.run' '^(TestA|Test'\''B)$'`; !strings.Contains(out, want) {
		t.Errorf("the guest was not given %s:\n%s", want, out)
	}
}

func TestPKCS11OPTEE_RunnerRefusesWithoutABuiltMachine(t *testing.T) {
	for _, tc := range []struct {
		name  string
		spoil func(f opteeFixture) error
		want  string
	}{
		{"the release is not built", func(f opteeFixture) error {
			return os.Remove(filepath.Join(f.cache, "9.9.9", ".tfw-built-ta"))
		}, "OP-TEE 9.9.9 is not built"},
		{"no checkout", func(f opteeFixture) error {
			return os.RemoveAll(filepath.Join(f.checkouts, "v1"))
		}, "no trusted-firmware checkout"},
		{"two checkouts", func(f opteeFixture) error {
			return os.CopyFS(filepath.Join(f.checkouts, "v2"), os.DirFS(filepath.Join(f.checkouts, "v1")))
		}, "more than one checkout"},
		{"no test program", func(f opteeFixture) error {
			return os.Remove(f.program)
		}, "no test program"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newOPTEEFixture(t, passingConsole, "0")
			if err := tc.spoil(f); err != nil {
				t.Fatal(err)
			}
			out, status := f.run(t)
			if status != 1 || !strings.Contains(out, tc.want) {
				t.Errorf("status %d, want 1 and %q:\n%s", status, tc.want, out)
			}
			if strings.Contains(out, "guest command:") {
				t.Errorf("the runner started a machine:\n%s", out)
			}
		})
	}
}

func TestPKCS11OPTEE_RunnerRefusesWithoutAnArgument(t *testing.T) {
	cmd := exec.Command(opteeRunner)
	cmd.Dir = repoRoot
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 2 || !strings.HasPrefix(string(out), "usage: ") {
		t.Errorf("%s without a test program: %v, %q; want status 2 and the usage", opteeRunner, err, out)
	}
}

func TestPKCS11OPTEE_TargetFailsWithoutCrossCompiler(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "aarch64-linux-gnu-gcc")
	cmd := exec.Command("make", "--no-print-directory", "-C", repoRoot, opteeTarget)
	cmd.Args = append(cmd.Args, "PKCS11_OPTEE_CC="+missing)
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("make %s succeeded without the cross compiler:\n%s", opteeTarget, out)
	}
	if !strings.Contains(string(out), "cross compiler "+missing+" not found") {
		t.Errorf("make %s must name the missing cross compiler; got:\n%s", opteeTarget, out)
	}
}
