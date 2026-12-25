package buildgates

import (
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// nightlyFIPSProblems lists how nightly.yml's fips job falls short of running
// the FIPS tests under the pinned module and under latest, both with
// GODEBUG=fips140=only (go-xkms#3956). It asks make what the job's own step
// runs for each module, so an override of the Makefile's setting shows too.
func nightlyFIPSProblems(t *testing.T, nightly []byte) []string {
	t.Helper()
	var wf struct {
		Jobs map[string]struct {
			If              string    `yaml:"if"`
			ContinueOnError any       `yaml:"continue-on-error"`
			Needs           yaml.Node `yaml:"needs"`
			Strategy        struct {
				FailFast *bool          `yaml:"fail-fast"`
				Matrix   map[string]any `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []struct {
				If              string            `yaml:"if"`
				ContinueOnError any               `yaml:"continue-on-error"`
				Env             map[string]string `yaml:"env"`
				Run             string            `yaml:"run"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(nightly, &wf); err != nil {
		return []string{"nightly.yml: " + err.Error()}
	}
	job, ok := wf.Jobs["fips"]
	if !ok {
		return []string{"nightly.yml has no fips job"}
	}

	var problems []string
	if job.If != "" || job.ContinueOnError != nil {
		problems = append(problems, "the fips job can be skipped or its failure ignored")
	}
	if job.Strategy.FailFast == nil || *job.Strategy.FailFast {
		problems = append(problems, "the fips job must set fail-fast: false, or one module's failure hides the other's result")
	}
	var modules []string
	if list, ok := job.Strategy.Matrix["module"].([]any); ok {
		for _, m := range list {
			if s, ok := m.(string); ok {
				modules = append(modules, s)
			}
		}
	}
	if len(job.Strategy.Matrix) != 1 {
		problems = append(problems, "the fips job's matrix has more than its module list, which can drop a leg")
	}
	for _, want := range []string{fipsModulePin, "latest"} {
		if !slices.Contains(modules, want) {
			problems = append(problems, "the fips job does not run under "+want)
		}
	}

	ran := false
	for _, step := range job.Steps {
		if strings.TrimSpace(step.Run) != "make test-fips" {
			continue
		}
		ran = true
		if step.If != "" || step.ContinueOnError != nil {
			problems = append(problems, "the fips test step can be skipped or its failure ignored")
		}
		for _, module := range modules {
			cmd := exec.Command("make", "-s", "-n", "-C", repoRoot, "test-fips")
			cmd.Env = os.Environ()
			for _, k := range slices.Sorted(maps.Keys(step.Env)) {
				cmd.Env = append(cmd.Env, k+"="+strings.ReplaceAll(step.Env[k], "${{ matrix.module }}", module))
			}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("make -n test-fips: %v\n%s", err, out)
			}
			for _, want := range []string{"GOFIPS140=" + module + " CGO_ENABLED=0", "-exec 'env GODEBUG=fips140=only'"} {
				if !strings.Contains(string(out), want) {
					problems = append(problems, "the "+module+" leg does not run the tests with "+want)
				}
			}
		}
	}
	if !ran {
		problems = append(problems, "the fips job does not run make test-fips")
	}

	needs := wf.Jobs["failure-issue"].Needs
	if !slices.ContainsFunc(needs.Content, func(n *yaml.Node) bool { return n.Value == "fips" }) {
		problems = append(problems, "failure-issue does not wait for the fips job, so its failure is not reported")
	}
	return problems
}

func TestNightlyRunsFIPSUnderBothModules(t *testing.T) {
	nightly, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "nightly.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nightlyFIPSProblems(t, nightly) {
		t.Error(p)
	}
}

func TestNightlyFIPSProblems_CanFail(t *testing.T) {
	const good = `jobs:
  fips:
    strategy:
      fail-fast: false
      matrix:
        module: [v1.26.0, latest]
    steps:
      - env:
          GOFIPS140_FIPS: ${{ matrix.module }}
        run: make test-fips
  failure-issue:
    needs: [fips]
`
	if p := nightlyFIPSProblems(t, []byte(good)); len(p) != 0 {
		t.Fatalf("good job: want no problems, got %v", p)
	}
	for _, tc := range []struct{ name, old, new, want string }{
		{"no job", "  fips:\n", "  other:\n", "no fips job"},
		{"no pinned leg", "[v1.26.0, latest]", "[latest]", "does not run under v1.26.0"},
		{"no latest leg", "[v1.26.0, latest]", "[v1.26.0]", "does not run under latest"},
		{"a leg excluded", "[v1.26.0, latest]", "[v1.26.0, latest]\n        exclude: [{module: latest}]", "can drop a leg"},
		{"module not passed on", "GOFIPS140_FIPS:", "OTHER:", "latest leg does not run the tests with GOFIPS140=latest"},
		{"fail-fast", "fail-fast: false", "fail-fast: true", "fail-fast"},
		{"another target", "make test-fips", "make test", "does not run make test-fips"},
		{"step failure ignored", "run: make test-fips", "continue-on-error: true\n        run: make test-fips", "step can be skipped"},
		{"job switched off", "  fips:\n", "  fips:\n    if: false\n", "job can be skipped"},
		{"failure not reported", "needs: [fips]", "needs: [scans]", "not reported"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bad := strings.Replace(good, tc.old, tc.new, 1)
			if p := strings.Join(nightlyFIPSProblems(t, []byte(bad)), "; "); !strings.Contains(p, tc.want) {
				t.Errorf("want a problem with %q, got %q", tc.want, p)
			}
		})
	}
}
