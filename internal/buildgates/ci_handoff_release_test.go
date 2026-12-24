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

// #3838: a job that takes handed-over images (`ci-registry.sh handoff use`)
// removes them from a self-hosted runner's daemon in its last step, whatever
// happened before it.

const (
	handoffUseCall     = "ci-registry.sh handoff use"
	handoffReleaseCall = "scripts/ci-registry.sh handoff release"
	alwaysTerm         = "always()"
	selfHostedTerm     = "runner.environment=='self-hosted'"
)

var (
	// handoffRefsVar is the make variable a Makefile call of handoff use
	// takes its references from.
	handoffRefsVar = regexp.MustCompile(`ci-registry\.sh handoff use \$\((?:strip \$\()?([A-Z_]+)\)`)
	runsMake       = regexp.MustCompile(`(?m)(^|[\s;&|($])make\s`)
	ifExpression   = regexp.MustCompile(`^\$\{\{(.*)\}\}$`)
)

// releaseStep is the part of a workflow step handoffReleaseProblems reads.
type releaseStep struct {
	Name    string            `yaml:"name"`
	If      string            `yaml:"if"`
	Timeout int               `yaml:"timeout-minutes"`
	Env     map[string]string `yaml:"env"`
	Run     string            `yaml:"run"`
}

// handoffRefsVars lists the make variables that make a target of the
// Makefile call handoff use, and reports a call that takes its references
// from anything else: the workflow check could not see the jobs that reach it.
func handoffRefsVars(mk string) (vars, problems []string) {
	for i, line := range strings.Split(mk, "\n") {
		if strings.HasPrefix(line, "#") || !strings.Contains(line, handoffUseCall) {
			continue
		}
		m := handoffRefsVar.FindStringSubmatch(line)
		if m == nil {
			problems = append(problems, fmt.Sprintf("Makefile line %d calls handoff use with references of no make variable", i+1))
			continue
		}
		vars = append(vars, m[1])
	}
	return vars, problems
}

// handoffReleaseProblems returns the ci.yml jobs that call handoff use, in a
// step or through a make target that is given one of refsVars, and what is
// wrong with the step that releases what they took.
func handoffReleaseProblems(body []byte, refsVars []string) (jobs, problems []string) {
	var wf struct {
		Env  map[string]string `yaml:"env"`
		Jobs map[string]struct {
			Env   map[string]string `yaml:"env"`
			Steps []releaseStep     `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &wf); err != nil {
		return nil, []string{"ci.yml does not parse: " + err.Error()}
	}
	names := func(s string) bool {
		return slices.ContainsFunc(refsVars, func(v string) bool { return strings.Contains(s, v) })
	}
	setIn := func(env map[string]string) bool {
		for k := range env {
			if slices.Contains(refsVars, k) {
				return true
			}
		}
		return false
	}
	for name, job := range wf.Jobs {
		direct, makes, refs := false, false, setIn(wf.Env) || setIn(job.Env)
		release, lastUse := -1, -1
		for i, s := range job.Steps {
			direct = direct || strings.Contains(s.Run, handoffUseCall)
			refs = refs || names(s.Run) || setIn(s.Env)
			if strings.Contains(s.Run, handoffReleaseCall) {
				release = i
				continue
			}
			if runsMake.MatchString(s.Run) {
				makes = true
				lastUse = i
			}
			if strings.HasPrefix(s.Name, "Tear down") || strings.Contains(s.Run, "ci-registry.sh handoff") {
				lastUse = i
			}
		}
		if !direct && (!makes || !refs) {
			continue
		}
		jobs = append(jobs, name)
		if release < 0 {
			problems = append(problems, name+" takes handed-over images and never runs "+handoffReleaseCall)
			continue
		}
		s := job.Steps[release]
		if release < lastUse {
			problems = append(problems, fmt.Sprintf("%s: %q runs before %q, which still uses the images", name, s.Name, job.Steps[lastUse].Name))
		}
		cond := strings.ReplaceAll(s.If, " ", "")
		if m := ifExpression.FindStringSubmatch(cond); m != nil {
			cond = m[1]
		}
		terms := strings.Split(cond, "&&")
		if !slices.Contains(terms, alwaysTerm) {
			problems = append(problems, name+": "+s.Name+" runs under "+s.If+"; want always(), or a failed job keeps its images")
		}
		if !slices.Contains(terms, selfHostedTerm) {
			problems = append(problems, name+": "+s.Name+" runs under "+s.If+"; want runner.environment == 'self-hosted'")
		}
		if len(terms) != 2 {
			problems = append(problems, name+": "+s.Name+" runs under "+s.If+"; want no other condition")
		}
		if s.Timeout <= 0 {
			problems = append(problems, name+": "+s.Name+" has no timeout-minutes")
		}
	}
	slices.Sort(jobs)
	return jobs, problems
}

func TestJobsReleaseTheHandedOverImages(t *testing.T) {
	vars, problems := handoffRefsVars(readCacheFile(t, "Makefile"))
	if len(vars) == 0 {
		t.Fatal("the Makefile calls handoff use nowhere: the parse found nothing to check")
	}
	jobs, more := handoffReleaseProblems([]byte(readCacheFile(t, ".github/workflows/ci.yml")), vars)
	for _, p := range append(problems, more...) {
		t.Error(p)
	}
	for _, want := range []string{"integration", "integration-images"} {
		if !slices.Contains(jobs, want) {
			t.Errorf("job %s is not among the jobs that call handoff use, %q: the parse has stopped seeing it", want, jobs)
		}
	}
}

// TestHandoffReleaseStepRuns runs each job's step as Actions does: with no
// script on disk (a failed checkout) it passes, and with one it releases what
// the job's make took, under the job's own tag.
func TestHandoffReleaseStepRuns(t *testing.T) {
	var wf struct {
		Jobs map[string]struct {
			Steps []releaseStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal([]byte(readCacheFile(t, ".github/workflows/ci.yml")), &wf); err != nil {
		t.Fatal(err)
	}
	for _, job := range []string{"integration", "integration-images"} {
		t.Run(job, func(t *testing.T) {
			steps := wf.Jobs[job].Steps
			i := slices.IndexFunc(steps, func(s releaseStep) bool { return strings.Contains(s.Run, handoffReleaseCall) })
			if i < 0 {
				t.Fatalf("no step runs %s", handoffReleaseCall)
			}
			dir := t.TempDir()
			run := func() string {
				cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-s")
				cmd.Stdin = strings.NewReader(steps[i].Run)
				cmd.Dir = dir
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "IT_PROJECT=go-xkms-ci-7-1-x"}
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("the step failed: %v\n%s", err, out)
				}
				return string(out)
			}
			run()
			if err := os.Mkdir(filepath.Join(dir, "scripts"), 0o750); err != nil {
				t.Fatal(err)
			}
			stub := "#!/bin/sh\necho \"called $* tag=$XKMS_IMAGE_TAG\"\n"
			if err := os.WriteFile(filepath.Join(dir, "scripts", "ci-registry.sh"), []byte(stub), 0o600); err != nil {
				t.Fatal(err)
			}
			if out := run(); !strings.Contains(out, "called handoff release tag=go-xkms-ci-7-1-x\n") {
				t.Errorf("the step does not release under the job's tag:\n%s", out)
			}
		})
	}
}

// TestHandoffReleaseChecksCatchARegression: each check fails one broken form.
func TestHandoffReleaseChecksCatchARegression(t *testing.T) {
	vars := []string{"INTEGRATION_IMAGE_REFS"}
	const cond = "${{ always() && runner.environment == 'self-hosted' }}"
	step := func(name, ifc, run string) string {
		s := "      - name: " + name + "\n"
		if ifc != "" {
			s += "        if: " + ifc + "\n"
		}
		return s + "        timeout-minutes: 5\n        run: " + run + "\n"
	}
	wf := func(steps ...string) []byte {
		return []byte("jobs:\n  integration:\n    steps:\n" + strings.Join(steps, ""))
	}
	pull := step("Suites", "", `make integration-images-pull INTEGRATION_IMAGE_REFS="$REFS"`)
	direct := step("Take", "", "scripts/ci-registry.sh handoff use a=b")
	env := "      - name: Suites\n        env:\n          INTEGRATION_IMAGE_REFS: x\n        run: make integration-test\n"
	down := step("Tear down", "always()", "docker compose down")
	release := func(ifc string) string {
		return step("Remove the handed-over images", ifc, handoffReleaseCall)
	}
	for name, good := range map[string][]byte{
		"through make":          wf(pull, down, release(cond)),
		"direct":                wf(direct, down, release(cond)),
		"through the step env":  wf(env, down, release(cond)),
		"the builder goes last": wf(pull, down, release(cond), step("Remove the image builder", "always()", "docker buildx rm b")),
	} {
		if jobs, p := handoffReleaseProblems(good, vars); len(p) != 0 || len(jobs) != 1 {
			t.Errorf("%s: a correct workflow gives jobs %q, problems %q", name, jobs, p)
		}
	}
	if jobs, p := handoffReleaseProblems(wf(step("Soak", "", "make integration-test"), down), vars); len(jobs) != 0 || len(p) != 0 {
		t.Errorf("a job that takes no handed-over image is checked: jobs %q, problems %q", jobs, p)
	}
	for name, bad := range map[string][]byte{
		"no release":                         wf(pull, down),
		"no release after a direct use":      wf(direct, down),
		"no release after an env use":        wf(env, down),
		"release before the teardown":        wf(pull, release(cond), down),
		"release before the suites":          wf(release(cond), pull),
		"release before a later make":        wf(pull, down, release(cond), step("Tear the stacks down", "always()", "make clean-test-containers")),
		"release only on success":            wf(pull, down, release("${{ runner.environment == 'self-hosted' }}")),
		"release without a condition":        wf(pull, down, release("")),
		"release on every runner kind":       wf(pull, down, release("always()")),
		"release on hosted runners":          wf(pull, down, release("${{ always() && runner.environment == 'github-hosted' }}")),
		"release widened by an or":           wf(pull, down, release("${{ always() && runner.environment == 'self-hosted' || true }}")),
		"release narrowed":                   wf(pull, down, release("${{ always() && runner.environment == 'self-hosted' && success() }}")),
		"release skipped on a cancelled run": wf(pull, down, release("${{ !cancelled() && runner.environment == 'self-hosted' }}")),
		"release without a timeout":          wf(pull, down, strings.Replace(release(cond), "        timeout-minutes: 5\n", "", 1)),
		"a workflow that does not parse":     []byte("jobs: ["),
	} {
		if _, p := handoffReleaseProblems(bad, vars); len(p) == 0 {
			t.Errorf("%s passed", name)
		}
	}
	if v, p := handoffRefsVars("x:\n\tscripts/ci-registry.sh handoff use $(strip $(A_REFS)))\n\tscripts/ci-registry.sh handoff use $(B_REFS) || exit 1\n"); !slices.Equal(v, []string{"A_REFS", "B_REFS"}) || len(p) != 0 {
		t.Errorf("a Makefile's calls give %q, problems %q", v, p)
	}
	if _, p := handoffRefsVars("x:\n\tscripts/ci-registry.sh handoff use a=b\n"); len(p) == 0 {
		t.Error("a Makefile call with written-down references passed")
	}
}
