package buildgates

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// workflowsDir holds the GitHub workflows, relative to this package's
// directory, where go test runs.
const workflowsDir = "../../.github/workflows"

// pullRequestGuard is the expression a workflow line that sets GO_TEST_PKGS
// or GO_LINT_PKGS must carry, so that the selection reaches make on
// pull_request runs only (row #2801: the merge queue still tests, races and
// lints everything).
const pullRequestGuard = "github.event_name == 'pull_request'"

// goTestPkgsVars are the make variables that narrow test, race and lint.
var goTestPkgsVars = []string{"GO_TEST_PKGS", "GO_LINT_PKGS"}

// unguardedGoTestPkgs returns one message per line of a workflow that names
// GO_TEST_PKGS or GO_LINT_PKGS without pullRequestGuard. A workflow that
// merge_group never triggers cannot narrow the merge queue's run, so it
// returns nothing for one.
func unguardedGoTestPkgs(name, workflow string) []string {
	if !strings.Contains(workflow, "merge_group") {
		return nil
	}
	var bad []string
	for i, line := range strings.Split(workflow, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		for _, v := range goTestPkgsVars {
			if strings.Contains(line, v) && !strings.Contains(line, pullRequestGuard) {
				bad = append(bad, fmt.Sprintf("%s:%d: %s set without %s", name, i+1, v, pullRequestGuard))
				break
			}
		}
	}
	return bad
}

// TestGoTestPkgsMergeQueueRunsUnnarrowed checks every workflow: a run that
// merge_group triggers leaves GO_TEST_PKGS and GO_LINT_PKGS unset, so the
// race, test and lint gates of the merge queue judge every package before
// main moves.
func TestGoTestPkgsMergeQueueRunsUnnarrowed(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join(workflowsDir, "*.y*ml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) == 0 {
		t.Fatalf("no workflow under %s", workflowsDir)
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, msg := range unguardedGoTestPkgs(filepath.Base(p), string(b)) {
			t.Error(msg)
		}
	}
}

// TestGoTestPkgsMergeQueueGuardCatchesUnguardedWiring proves the check above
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
		{"guarded env", header + "      - env:\n          GO_TEST_PKGS: ${{ github.event_name == 'pull_request' && steps.sel.outputs.pkgs || '' }}\n", false},
		{"commented line", header + "      # GO_TEST_PKGS stays unset on merge_group\n      - run: make race\n", false},
		{"no selection", header + "      - run: make race\n", false},
		{"pull_request only workflow", "on:\n  pull_request:\njobs:\n  x:\n    env:\n      GO_TEST_PKGS: ./pkg/x\n", false},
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
