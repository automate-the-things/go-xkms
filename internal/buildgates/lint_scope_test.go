package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// go-xkms#2801 (owner ruling 1931): the Devcontainer lint job lints a pull
// request's scope (scripts/lint-scope.sh over the unit-test selector) and
// every module on any other event. The scope reaches make lint through the
// git directory's ci-lint-base file, which only the job's `Lint scope` step
// writes, and only on a pull_request event. These tests hold the merge queue
// (and push) to the whole-module lint.

const lintScopeStep = "Lint scope (pull request only)"

type lintJobStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

// lintJobSteps returns the steps of ci.yml's Devcontainer lint job.
func lintJobSteps(t *testing.T) []lintJobStep {
	t.Helper()
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Jobs map[string]struct {
			Name  string        `yaml:"name"`
			Steps []lintJobStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &wf); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	lint, ok := wf.Jobs["lint"]
	if !ok || !strings.HasPrefix(lint.Name, "Devcontainer lint") {
		t.Fatalf("%s has no Devcontainer lint job under jobs.lint", ciWorkflow)
	}
	return lint.Steps
}

// lintScopeRun returns the run script of the lint job's scope step, failing
// the test unless it runs before `make lint` and reads the event by name.
func lintScopeRun(t *testing.T) string {
	t.Helper()
	scope, lint := -1, -1
	steps := lintJobSteps(t)
	for i, s := range steps {
		switch {
		case s.Name == lintScopeStep:
			scope = i
		case strings.Contains(s.Run, "make lint "):
			lint = i
		}
	}
	if scope < 0 || lint < 0 {
		t.Fatalf("the lint job needs a %q step and a make lint step (found %d, %d)", lintScopeStep, scope, lint)
	}
	if scope > lint {
		t.Fatalf("%q must run before make lint", lintScopeStep)
	}
	if got := steps[scope].Env["EVENT"]; got != "${{ github.event_name }}" {
		t.Fatalf("%q must read EVENT from github.event_name, got %q", lintScopeStep, got)
	}
	return steps[scope].Run
}

// TestMergeQueueLintHasNoPackageScope: no step of the lint job hands make
// lint a scope or a revision of its own (LINT_BASE, a package list,
// --new-from-rev); the only scope is the ci-lint-base file, whose step
// writes it after an early exit on every event but pull_request.
func TestMergeQueueLintHasNoPackageScope(t *testing.T) {
	run := lintScopeRun(t)
	for _, s := range lintJobSteps(t) {
		for _, bad := range []string{"LINT_BASE", "--new-from-rev", "lint-scope.sh", "touched-packages.sh", "GO_LINT_PKGS", "GO_TEST_PKGS"} {
			if strings.Contains(s.Run, bad) {
				t.Errorf("lint job step %q names %s: the scope comes from the ci-lint-base file alone", s.Name, bad)
			}
		}
		// LINT_PART only splits the passes between the matrix parts; it never
		// narrows what the parts lint together.
		// GOMEMLIMIT bounds golangci-lint's heap and changes no finding.
		if strings.Contains(s.Run, "make lint ") && !regexp.MustCompile(`"make lint (LINT_PART=\$\{PART#lint-\} )?GO_BUILD_TAGS='\$GO_BUILD_TAGS' GOMEMLIMIT=8GiB"`).MatchString(s.Run) {
			t.Errorf("lint job step %q must run make lint with LINT_PART, GO_BUILD_TAGS and GOMEMLIMIT=8GiB alone: %q", s.Name, s.Run)
		}
		if strings.Contains(s.Run, "make vet") && !strings.Contains(s.Run, `"make vet LINT_PART=${PART#lint-}"`) {
			t.Errorf("lint job step %q runs make vet with more than LINT_PART: %q", s.Name, s.Run)
		}
	}
	rm := strings.Index(run, `rm -f "$f"`)
	gate := strings.Index(run, `if [ "$EVENT" != pull_request ]; then`)
	write := strings.Index(run, `>"$f"`)
	if rm < 0 || gate < 0 || write < 0 || rm >= gate || gate >= write {
		t.Fatalf("%q must remove ci-lint-base, then exit on every event but pull_request, before it writes the file", lintScopeStep)
	}
}

// TestScopedPullRequestLintCannotProveMergeGroupLint holds that a green
// pull_request run, whose lint covers only the touched packages, never lets
// the merge_group run skip its whole-module lint: no MQ_PROOF_JOBS entry
// names the lint job (by key or by job-name prefix), and the lint job's
// condition does not read mq_skip.
func TestScopedPullRequestLintCannotProveMergeGroupLint(t *testing.T) {
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf struct {
		Jobs map[string]struct {
			Name  string `yaml:"name"`
			If    string `yaml:"if"`
			Steps []struct {
				Env map[string]string `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &wf); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	lint, ok := wf.Jobs["lint"]
	if !ok || !strings.HasPrefix(lint.Name, "Devcontainer lint") {
		t.Fatalf("%s has no Devcontainer lint job under jobs.lint", ciWorkflow)
	}
	if strings.Contains(lint.If, "mq_skip") {
		t.Errorf("lint job condition reads mq_skip: a scoped pull_request lint would skip the merge_group lint: %q", lint.If)
	}
	found := false
	for _, job := range wf.Jobs {
		for _, s := range job.Steps {
			proof, ok := s.Env["MQ_PROOF_JOBS"]
			if !ok {
				continue
			}
			found = true
			for _, line := range strings.Split(proof, "\n") {
				key, prefix, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				if key == "lint" || strings.HasPrefix(lint.Name, prefix) {
					t.Errorf("MQ_PROOF_JOBS entry %q lets a scoped pull_request lint prove the merge_group lint", line)
				}
			}
		}
	}
	if !found {
		t.Fatalf("%s has no MQ_PROOF_JOBS step env", ciWorkflow)
	}
}

// TestLintScopeStepLeavesNoScopeOffPullRequest runs the step's script in a
// throwaway repository holding a scope file from an earlier run: on
// merge_group and push it removes the file and writes none, so make lint
// lints every module.
func TestLintScopeStepLeavesNoScopeOffPullRequest(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	run := lintScopeRun(t)
	for _, event := range []string{"merge_group", "push", "schedule"} {
		t.Run(event, func(t *testing.T) {
			repo := t.TempDir()
			head := bashStdin(t, repo, "set -e\n"+
				"git init -q\n"+
				"git -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false commit -q --allow-empty -m base\n"+
				"git rev-parse HEAD\n")
			stale := filepath.Join(repo, ".git", "ci-lint-base")
			if err := os.WriteFile(stale, []byte(head+" "+head+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			bashStdin(t, repo, "set -e\n"+run, "EVENT="+event)
			if _, err := os.Stat(stale); !os.IsNotExist(err) {
				t.Fatalf("on %s the step left ci-lint-base in place (stat: %v): make lint would lint a scope", event, err)
			}
		})
	}
}

// bashStdin runs script with bash in dir, the script on standard input so
// the command line is constant, and returns its trimmed output; extra
// environment entries go after the process's own.
func bashStdin(t *testing.T, dir, script string, env ...string) string {
	t.Helper()
	cmd := exec.Command("bash", "-s")
	cmd.Dir = dir
	cmd.Stdin = strings.NewReader(script)
	cmd.Env = append(os.Environ(), env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("bash in %s: %v: %s", dir, err, out)
	}
	return strings.TrimSpace(string(out))
}

// TestMakeLintScopesOnlyFromItsOwnHead: LINT_BASE is empty by default, and
// make lint takes a base from ci-lint-base only when the file names HEAD.
func TestMakeLintScopesOnlyFromItsOwnHead(t *testing.T) {
	mk := readMakefile(t)
	if !regexp.MustCompile(`(?m)^LINT_BASE \?=[ \t]*$`).MatchString(mk) {
		t.Error("the Makefile must declare an empty LINT_BASE default (`LINT_BASE ?=`): a bare make lint lints every module")
	}
	if !regexp.MustCompile(`(?m)^LINT_BASE_FILE := ci-lint-base$`).MatchString(mk) {
		t.Error("LINT_BASE_FILE must be ci-lint-base, the file ci.yml's lint job writes")
	}
	if !strings.Contains(mk, `[ "$$lb_head" = "$$(git rev-parse HEAD 2>/dev/null)" ]`) {
		t.Error("make lint must take a base from LINT_BASE_FILE only when the file's first field is HEAD")
	}
}
