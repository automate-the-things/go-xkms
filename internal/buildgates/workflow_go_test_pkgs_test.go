package buildgates

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// githubDir holds the GitHub workflows and actions, relative to this
// package's directory, where go test runs.
const githubDir = "../../.github"

// pullRequestGuard is the form every expression that sets GO_TEST_PKGS or
// GO_LINT_PKGS must start with, so that the selection reaches make on
// pull_request runs only (row #2801: the merge queue still tests, races and
// lints everything). The && matters: with || a merge_group run, where the
// left side is false, would yield the selection.
const pullRequestGuard = "github.event_name == 'pull_request' &&"

// emptyFallback is the one fallback a guarded expression may end with.
const emptyFallback = "|| ''"

// goTestPkgsVars are the make variables that narrow test, race and lint.
var goTestPkgsVars = []string{"GO_TEST_PKGS", "GO_LINT_PKGS"}

// queueReachable reports whether a workflow can run for the merge queue:
// it triggers on merge_group itself, or it is a reusable workflow
// (workflow_call) that a merge_group workflow can call.
func queueReachable(workflow string) bool {
	return strings.Contains(workflow, "merge_group") || strings.Contains(workflow, "workflow_call")
}

// guardedExpressions reports whether line carries at least one ${{ }}
// expression and every one has the form
// "github.event_name == 'pull_request' && <value>", optionally followed by
// "|| ”", with no other || in <value>. Any other form, an unterminated
// expression, or a value with no expression at all (a shell variable, a
// literal) fails closed.
func guardedExpressions(line string) bool {
	rest := line
	seen := false
	for {
		start := strings.Index(rest, "${{")
		if start < 0 {
			return seen
		}
		rest = rest[start+len("${{"):]
		end := strings.Index(rest, "}}")
		if end < 0 {
			return false
		}
		expr := strings.TrimSpace(rest[:end])
		rest = rest[end+len("}}"):]
		value, ok := strings.CutPrefix(expr, pullRequestGuard)
		if !ok {
			return false
		}
		value = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(value), emptyFallback))
		if value == "" || strings.Contains(value, "||") {
			return false
		}
		seen = true
	}
}

// unguardedGoTestPkgs returns one message per line of a workflow or action
// that names GO_TEST_PKGS or GO_LINT_PKGS without the pullRequestGuard form.
func unguardedGoTestPkgs(name, text string) []string {
	var bad []string
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, v := range goTestPkgsVars {
			if strings.Contains(line, v) && !guardedExpressions(line) {
				bad = append(bad, fmt.Sprintf("%s:%d: %s set without %s", name, i+1, v, pullRequestGuard))
				break
			}
		}
	}
	return bad
}

// isYAML reports whether path names a YAML file.
func isYAML(path string) bool {
	ext := filepath.Ext(path)
	return ext == ".yml" || ext == ".yaml"
}

// scanGoTestPkgs checks the workflows and actions under dir (a .github
// directory). A workflow is checked when the merge queue can reach it
// (queueReachable); every composite action under actions/ is checked, since
// any queue job may use one. It returns the number of workflows found and
// one message per unguarded line.
func scanGoTestPkgs(dir string) (int, []string, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "workflows", "*.y*ml"))
	if err != nil {
		return 0, nil, err
	}
	var bad []string
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			return 0, nil, err
		}
		if queueReachable(string(b)) {
			bad = append(bad, unguardedGoTestPkgs(filepath.Join("workflows", filepath.Base(p)), string(b))...)
		}
	}
	actions := filepath.Join(dir, "actions")
	err = filepath.WalkDir(actions, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) && p == actions {
				return nil
			}
			return err
		}
		if d.IsDir() || !isYAML(p) {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		bad = append(bad, unguardedGoTestPkgs(rel, string(b))...)
		return nil
	})
	if err != nil {
		return 0, nil, err
	}
	return len(paths), bad, nil
}

// TestGoTestPkgsMergeQueueRunsUnnarrowed checks every workflow and action: a
// run that merge_group triggers leaves GO_TEST_PKGS and GO_LINT_PKGS unset,
// so the race, test and lint gates of the merge queue judge every package
// before main moves.
func TestGoTestPkgsMergeQueueRunsUnnarrowed(t *testing.T) {
	n, bad, err := scanGoTestPkgs(githubDir)
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatalf("no workflow under %s", filepath.Join(githubDir, "workflows"))
	}
	for _, msg := range bad {
		t.Error(msg)
	}
}

// TestGoTestPkgsMergeQueueGuardCatchesUnguardedWiring proves the line check
// fails on wiring that would narrow a merge_group run, and passes wiring that
// sets the selection on pull_request runs only.
func TestGoTestPkgsMergeQueueGuardCatchesUnguardedWiring(t *testing.T) {
	const header = "on:\n  pull_request:\n  merge_group:\njobs:\n  race:\n    steps:\n"
	cases := []struct {
		name, workflow string
		wantBad        bool
	}{
		{"unguarded env", header + "      - env:\n          GO_TEST_PKGS: ${{ steps.sel.outputs.pkgs }}\n", true},
		{"unguarded lint env", header + "      - env:\n          GO_LINT_PKGS: ./pkg/x\n", true},
		{"unguarded make argument", header + "      - run: make race GO_TEST_PKGS=\"${{ steps.sel.outputs.pkgs }}\"\n", true},
		{"unguarded GITHUB_ENV export", header + "      - run: echo \"GO_TEST_PKGS=$P\" >> \"$GITHUB_ENV\"\n", true},
		{"or operator", header + "      - env:\n          GO_TEST_PKGS: ${{ github.event_name == 'pull_request' || steps.sel.outputs.pkgs }}\n", true},
		{"guard not first", header + "      - env:\n          GO_TEST_PKGS: ${{ steps.sel.outputs.pkgs || github.event_name == 'pull_request' && 'x' }}\n", true},
		{"non-empty fallback", header + "      - env:\n          GO_TEST_PKGS: ${{ github.event_name == 'pull_request' && steps.sel.outputs.pkgs || './pkg/x' }}\n", true},
		{"guard text outside the expression", header + "      - env:\n          GO_TEST_PKGS: ${{ steps.sel.outputs.pkgs }} # github.event_name == 'pull_request' &&\n", true},
		{"second expression unguarded", header + "      - run: make race GO_TEST_PKGS=\"${{ github.event_name == 'pull_request' && steps.sel.outputs.pkgs }}\" GO_LINT_PKGS=\"${{ steps.sel.outputs.pkgs }}\"\n", true},
		{"unterminated expression", header + "      - env:\n          GO_TEST_PKGS: ${{ github.event_name == 'pull_request' && steps.sel.outputs.pkgs\n", true},
		{"guarded env", header + "      - env:\n          GO_TEST_PKGS: ${{ github.event_name == 'pull_request' && steps.sel.outputs.pkgs || '' }}\n", false},
		{"guarded env without fallback", header + "      - env:\n          GO_TEST_PKGS: ${{ github.event_name == 'pull_request' && steps.sel.outputs.pkgs }}\n", false},
		{"commented line", header + "      # GO_TEST_PKGS stays unset on merge_group\n      - run: make race\n", false},
		{"no selection", header + "      - run: make race\n", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			bad := unguardedGoTestPkgs("ci.yml", tc.workflow)
			if got := len(bad) > 0; got != tc.wantBad {
				t.Errorf("unguardedGoTestPkgs = %q, want flagged %v", bad, tc.wantBad)
			}
		})
	}
}

// TestGoTestPkgsScanReachesReusableWorkflowsAndActions proves the scan checks
// reusable workflows and composite actions, which a merge_group run can
// reach, and skips a workflow only pull_request triggers.
func TestGoTestPkgsScanReachesReusableWorkflowsAndActions(t *testing.T) {
	const unguarded = "        GO_TEST_PKGS: ${{ inputs.pkgs }}\n"
	cases := []struct {
		name    string
		files   map[string]string
		wantBad bool
	}{
		{"merge_group workflow", map[string]string{
			"workflows/ci.yml": "on:\n  merge_group:\njobs:\n  x:\n    env:\n" + unguarded,
		}, true},
		{"reusable workflow", map[string]string{
			"workflows/ci.yml":   "on:\n  merge_group:\njobs:\n  x:\n    uses: ./.github/workflows/race.yml\n",
			"workflows/race.yml": "on:\n  workflow_call:\njobs:\n  x:\n    env:\n" + unguarded,
		}, true},
		{"composite action", map[string]string{
			"workflows/ci.yml":        "on:\n  merge_group:\njobs:\n  x:\n    steps:\n      - uses: ./.github/actions/race\n",
			"actions/race/action.yml": "runs:\n  using: composite\n  steps:\n    - shell: bash\n      env:\n" + unguarded,
		}, true},
		{"nested composite action", map[string]string{
			"workflows/ci.yml":            "on:\n  merge_group:\n",
			"actions/go/race/action.yaml": "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: make race GO_TEST_PKGS=\"$PKGS\"\n",
		}, true},
		{"guarded composite action", map[string]string{
			"workflows/ci.yml":        "on:\n  merge_group:\n",
			"actions/race/action.yml": "runs:\n  using: composite\n  steps:\n    - shell: bash\n      env:\n        GO_TEST_PKGS: ${{ github.event_name == 'pull_request' && inputs.pkgs || '' }}\n",
		}, false},
		{"pull_request only workflow", map[string]string{
			"workflows/pr.yml": "on:\n  pull_request:\njobs:\n  x:\n    env:\n" + unguarded,
		}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for rel, body := range tc.files {
				p := filepath.Join(dir, rel)
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			n, bad, err := scanGoTestPkgs(dir)
			if err != nil {
				t.Fatal(err)
			}
			if n == 0 {
				t.Fatal("scan found no workflow")
			}
			if got := len(bad) > 0; got != tc.wantBad {
				t.Errorf("scanGoTestPkgs = %q, want flagged %v", bad, tc.wantBad)
			}
		})
	}
}
