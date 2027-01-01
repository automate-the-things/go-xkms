package buildgates

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestCITemplateV151Note pins the ci.yml half of the handbook 86 pair
// (c4de1f7d): ci.yml v1.51 has no job change (its Runner labels step is one
// go-xkms does not take). The code-review.yml half is not part of this file.
func TestCITemplateV151Note(t *testing.T) {
	const ciWorkflow = "../../.github/workflows/ci.yml"
	ci, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`\A# ci-template: v1\.(5[1-9]|[6-9][0-9])(\.[0-9]+)? `),
		regexp.MustCompile(`(?m)^# v1\.51 \(handbook c4de1f7d, #86\): `),
	} {
		if !want.Match(ci) {
			t.Errorf("%s does not match %s", ciWorkflow, want)
		}
	}
}

// TestCITemplateV161MainPushGroup pins ci.yml v1.61 (#2435) on v1.53's
// groups (handbook 88c10e76, ruling 1087), under v1.61's header (v1.60's
// runner selection, handbook 1ad68ab8, b18e6499 and 1bea157, ruling 1137):
// each push to main runs in its own group, main-push-{sha}, so a later main
// push no longer cancels it; any other main run shares one group per event;
// a schedule run keeps its repository group and every other ref keeps
// github.ref. CI Gate runs on !cancelled() off pull_request, so a cancelled
// main run posts a skipped gate; a pull request keeps always().
func TestCITemplateV161MainPushGroup(t *testing.T) {
	const ciWorkflow = "../../.github/workflows/ci.yml"
	ci, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`\A# ci-template: v1\.87\.0 — canonical CI for all first-party Go repos\.\n# CI_PR_RUNNER_LABEL \(ci-template v1\.88\.0, [^\n]*\n(?:# [^\n]*\n){4}# CI_QUEUE_RUNNER_LABEL \(ci-template v1\.89\.0, [^\n]*\n(?:# [^\n]*\n){5}# ci-template v1\.89\.1, taken ahead of the full catch-up: preflight, gitleaks and\n# queue-sweep are hosted in every event, whatever the label holds: they have no\n# overflow, and every job waits for preflight\.\n# The two suites that import PyYAML, which the queue runners do not have, run\n# in the always-hosted job template-harness\.\n# ci-template v1\.90\.0, taken ahead of the full catch-up: for the runs that still\n# choose, pull requests and pushes to main, \x60balanced\x60 measures the queues: own\n# runners while no job waits there, then hosted while none waits there, then the\n# shorter wait\. Its rule for the small jobs is not taken: v1\.94\.0 and v1\.95\.0\n# below place them\. runner-select-tests\.py part R\.\n# ci-template v1\.94\.0, taken ahead of the full catch-up: [^\n]*\n(?:# [^\n]*\n){4}# ci-template v1\.95\.0, taken ahead of the full catch-up: [^\n]*\n(?:# [^\n]*\n){2}# v1\.87\.0 \(`),
		regexp.MustCompile(`(?m)^# v1\.86\.3 \(`),
		regexp.MustCompile(`(?m)^# v1\.86\.2: `),
		regexp.MustCompile(`(?m)^# v1\.86\.1 \(`),
		regexp.MustCompile(`(?m)^# v1\.85\.0 \(`),
		regexp.MustCompile(`(?m)^# v1\.84\.0 \(`),
		regexp.MustCompile(`(?m)^# v1\.83\.1 \(`),
		regexp.MustCompile(`(?m)^# v1\.83\.0 \(`),
		regexp.MustCompile(`(?m)^# v1\.82\.0 \(`),
		regexp.MustCompile(`(?m)^# v1\.81\.1 \(`),
		regexp.MustCompile(`(?m)^# v1\.81 \(`),
		regexp.MustCompile(`(?m)^# v1\.80 \(`),
		regexp.MustCompile(`(?m)^# v1\.77 \(`),
		regexp.MustCompile(`(?m)^# v1\.76 \(`),
		regexp.MustCompile(`(?m)^# v1\.73 \(`),
		regexp.MustCompile(`(?m)^  merge_group:\n    types: \[checks_requested\]\n`),
		regexp.MustCompile(`(?m)^# v1\.60 \(handbook 1bea157, #123\): `),
		regexp.MustCompile(`(?m)^# v1\.59 \(handbook b18e6499, #113\): `),
		regexp.MustCompile(`(?m)^# v1\.54 \(handbook 1ad68ab8, #104; Tenant Agent ruling 1137\): `),
		regexp.MustCompile(`(?m)^# v1\.52 `),
		regexp.MustCompile(`(?m)^# v1\.53 \(handbook 17803e85\): `),
		// v1.81 (3): the same groups, and cancel-in-progress is true on a
		// pull request only, so a push to main, a merge_group run or a
		// schedule run is never cancelled.
		regexp.MustCompile(`(?m)^concurrency:\n  group: \$\{\{ github\.workflow \}\}-\$\{\{ github\.event_name == 'schedule' && format\('schedule-\{0\}', github\.repository\) \|\| github\.ref == 'refs/heads/main' && github\.event_name == 'push' && format\('main-push-\{0\}', github\.sha\) \|\| github\.ref == 'refs/heads/main' && format\('main-\{0\}', github\.event_name\) \|\| github\.ref \}\}\n  cancel-in-progress: \$\{\{ github\.event_name != 'push' && github\.event_name != 'merge_group' && github\.event_name != 'schedule' \}\}\n`),
		// v1.67 (DS-11073): with CI_MERGE_QUEUE `true` a pull request takes
		// !cancelled(); the merge_group run keeps always().
		regexp.MustCompile(`(?m)^    if: \$\{\{ \(\(github\.event_name == 'merge_group' \|\| \(startsWith\(github\.event_name, 'pull_request'\) && vars\.CI_MERGE_QUEUE != 'true'\)\) && always\(\) \|\| !cancelled\(\)\) && \(github\.event_name != 'schedule' \|\| needs\.preflight\.outputs\.verdict != 'busy'\) && !\(github\.event_name == 'pull_request' && vars\.CI_MERGE_QUEUE == 'true' && needs\.preflight\.result == 'success' && needs\.preflight\.outputs\.verdict == 'held' && startsWith\(needs\.preflight\.outputs\.hold, 'draft'\)\) \}\}\n`),
	} {
		if !want.Match(ci) {
			t.Errorf("%s does not match %s", ciWorkflow, want)
		}
	}
	// v1.67 held runs: preflight's hold step and the guard's `held` verdict;
	// v1.69: needs-owner is the only hold label; v1.70: CI Gate's held run
	// is its own step, which passes only under CI_MERGE_QUEUE `true`, and
	// the fail-closed step skips on it.
	for _, want := range []string{
		"      - name: Hold a pull request run (v1.67)\n        id: hold\n        if: ${{ github.event_name == 'pull_request' }}\n",
		"HOLD_LABELS: 'needs-owner'   # v1.69: needs-owner only\n",
		"          HOLD: ${{ steps.hold.outputs.reason }}   # v1.67\n",
		"          elif [ \"$EVENT\" = pull_request ] && [ -n \"$HOLD\" ]; then\n",
		"      hold: ${{ steps.hold.outputs.reason }}",
		"      pull-requests: read     # v1.67",
		"      - name: Report a held run (v1.70)\n        id: held\n        if: ${{ github.event_name == 'pull_request' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' }}\n",
		"          MERGE_QUEUE: ${{ vars.CI_MERGE_QUEUE }}\n",
		"      - name: Fail closed on any non-success\n        if: ${{ steps.held.outcome == 'skipped' }}   # v1.70\n",
	} {
		if !strings.Contains(string(ci), want) {
			t.Errorf("%s lacks the held-run text %q", ciWorkflow, want)
		}
	}
	if n := len(regexp.MustCompile(`github\.sha`).FindAll(regexp.MustCompile(`(?m)^  group: [^\n]*`).Find(ci), -1)); n != 1 {
		t.Errorf("%s: the concurrency group names github.sha %d times, want once (v1.61: main-push-{sha} only)", ciWorkflow, n)
	}
}
