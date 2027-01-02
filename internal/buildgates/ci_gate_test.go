package buildgates

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// ciWorkflow is ci.yml, relative to this package's directory, where go test
// runs.
const ciWorkflow = "../../.github/workflows/ci.yml"

// gateJob is the one required check; every other job reports through it.
const gateJob = "ci-gate"

// fullTierIf is a full-tier job's selection (ci-template v1.23): every event
// but a pull request, or the ci:full label. Conditions are compared after
// collapsing whitespace and dropping a ${{ }} wrapper, so a folded `if: >-`
// matches.
const fullTierIf = "github.event_name != 'pull_request' ||" +
	" contains(github.event.pull_request.labels.*.name, 'ci:full')"

// fullTierEnv is the workflow's CI_FULL_TIER env, which CI Gate's FULL_TIER
// reads: fullTierIf less a workflow_dispatch off main, which the schedule
// guard refuses (ci-template v1.30, fix 5). A job's own if: needs no such
// term, because it also requires the guard's `run` verdict.
const fullTierEnv = "(github.event_name != 'pull_request' &&" +
	" (github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main')) ||" +
	" contains(github.event.pull_request.labels.*.name, 'ci:full')"

// draftIf is the draft guard (ci-template v1.26): a draft pull request runs no
// CI, so every job but CI Gate skips on one. A PR-tier job's whole if: is the
// guard, unless it needs another job and skips with it.
const draftIf = "!github.event.pull_request.draft"

// fullTierJobIf is the whole condition of a full-tier job: the full tier, and
// never a draft (ci-template v1.26).
const fullTierJobIf = "(" + fullTierIf + ") && " + draftIf

// integrationPaths is the v1.76 clause (ci-template v1.76, item 412): a
// ci:full pull request runs a full-tier job under the schedule guard only
// when a changed file matches INTEGRATION_PATTERN.
const integrationPaths = "needs.preflight.outputs.integration_paths != 'false'"

// docsPushSkip is the v1.87.0 clause: a push to main that changes
// documentation only runs no job that carries it, and CI Gate accepts the
// skip of any job it does not tag pr. A `code` and a `scoped` job skip then
// on docs_only and lint_gates, and Integration on integration_paths.
const docsPushSkip = "needs.preflight.outputs.docs_push != 'true'"

// gateDraft is CI Gate's DRAFT env, which fails the gate on a draft rather
// than let it pass on skipped jobs (ci-template v1.26).
const gateDraft = "${{ github.event.pull_request.draft == true }}"

// nightlyIf is the condition of a job CI Gate marks nightly: the schedule and
// workflow_dispatch only (ci-template v1.24).
const nightlyIf = "github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"

// scheduleGuardJob is the job whose verdict decides whether a job runs: the
// ci-template v1.29.3 schedule guard, a step of the preflight job since
// v1.34.
const scheduleGuardJob = "preflight"

// verdictRun is the clause a guarded job adds to its if: (ci-template v1.30),
// so that it runs only on the guard's `run`: not on a busy schedule run, a
// refused run or a proven main push. A job may carry it only when it needs
// the guard's job.
const verdictRun = "needs.preflight.outputs.verdict == 'run'"

// guardedNightlyIf is nightlyIf under the guard (v1.30).
const guardedNightlyIf = "(" + nightlyIf + ") && " + verdictRun

// scopedIf is the whole condition of the lint-gates job, CI Gate's `scoped`
// tier (v1.30, fix 3): never a draft, the guard's `run`, and on a pull
// request a changed file that matches LINT_GATES_PATTERN.
const scopedIf = draftIf + " && " + verdictRun + " && needs.preflight.outputs.lint_gates != 'false'"

// codeIf is the whole condition of a `code` job (v1.30; the #2261 split):
// the guard's `run`, not a docs-only pull request and (ci-template v1.84.0)
// not a pull request under the merge queue whose diff misses CODE_PATTERN,
// on either of which CI Gate accepts its skip.
const codeIf = verdictRun + " && needs.preflight.outputs.docs_only != 'true' && needs.preflight.outputs.code_paths != 'false'"

// pathsIf is the whole condition of the pkcs11-optee job, CI Gate's `paths`
// tier (#4147): the guard's `run` or `proven`, never a draft, and not a run
// whose preflight answered false. The run that proved a tree may have skipped
// the job, so a proof does not stand for it. An empty answer runs the job. It
// holds no docsPushSkip: the selector answers false for a docs-only push to
// main, and CI Gate accepts a skip of this tier on that answer only.
const pathsIf = "(" + verdictRun + " || needs.preflight.outputs.verdict == 'proven') && " + draftIf +
	" && needs.preflight.outputs.pkcs11_optee != 'false'"

// diffIf is the whole condition of a `diff` job (ci-template v1.80, the
// gitleaks job): it scans a pull request's diff, so it runs on pull_request
// and merge_group only, never on a draft, under the guard.
const diffIf = "(github.event_name == 'pull_request' || github.event_name == 'merge_group') && " +
	draftIf + " && " + verdictRun

// mqSkip is the clause v1.80 appends to a guarded job's if:: a merge_group
// run skips the job when a green pull_request run of the same tree proved it.
// The key must be the job's own name.
func mqSkip(name string) string {
	return " && !contains(needs.preflight.outputs.mq_skip, '," + name + ",')"
}

// failureIssueJob is the ci-template v1.81 job that reports a failed
// schedule run: a reusable-workflow caller of failureIssueWorkflow that
// needs every job, CI Gate included, so it runs after the gate and cannot be
// in the gate's needs or have a check line there.
const failureIssueJob = "failure-issue"

// failureIssueWorkflow is the workflow failureIssueJob calls (failure-issue.yml
// v1, shipped with ci-template v1.81).
const failureIssueWorkflow = "./.github/workflows/failure-issue.yml"

// localWorkflowPrefix starts the `uses:` of a job that calls a reusable
// workflow of this repository.
const localWorkflowPrefix = "./.github/workflows/"

// reportsAfterGate reports whether name is the ci-template v1.81
// failure-issue job: named failureIssueJob, calling failureIssueWorkflow, and
// needing the gate. Only that job is exempt from the gate's needs and check
// lines; any other job, or a failure-issue job of another shape, is not.
func reportsAfterGate(name string, j job) bool {
	return name == failureIssueJob && j.Uses == failureIssueWorkflow && slices.Contains(j.Needs, gateJob)
}

// runsOutsideGate reports the ci-template v1.86 jobs that, like
// failure-issue, are neither in CI Gate's needs nor checked by it: the
// queue sweep runs on merge_group alone (it cancels superseded group
// runs), and the selection audit runs on the nightly schedule alone. Each
// must keep that event guard in its if:, so a PR or push run never depends
// on it.
func runsOutsideGate(name string, j job) bool {
	terms := andTerms(condition(j.If))
	switch name {
	case "queue-sweep":
		return slices.Contains(terms, "github.event_name == 'merge_group'")
	case "affected-audit":
		return slices.Contains(terms, "github.event_name == 'schedule'")
	}
	return false
}

// andTerms splits an expression into its top-level && terms (outside any
// parentheses or quotes).
func andTerms(cond string) []string {
	var terms []string
	depth, quoted, start := 0, false, 0
	for i := 0; i < len(cond); i++ {
		switch c := cond[i]; {
		case c == '\'':
			quoted = !quoted
		case quoted:
		case c == '(':
			depth++
		case c == ')':
			depth--
		case depth == 0 && strings.HasPrefix(cond[i:], " && "):
			terms = append(terms, strings.TrimSpace(cond[start:i]))
			start = i + len(" && ")
			i += len(" && ") - 1
		}
	}
	if rest := strings.TrimSpace(cond[start:]); rest != "" {
		terms = append(terms, rest)
	}
	return terms
}

// toolchainHandover is the v1.85 handover term that lets a consumer run
// when the toolchain job skipped on a registry hit.
const toolchainHandover = `contains(fromJSON('["success","skipped"]'), needs.toolchain.result)`

// stripHandover removes the ci-template v1.85 status prefix from a job's
// if: terms. A job whose if: carries !cancelled() runs after a failed or
// skipped need unless it names each need's result itself; so the prefix is
// accepted only when every need has its own result term (preflight and any
// other need: == 'success'; toolchain: success or skipped). A need without
// one is a problem: the job would run after that need failed.
func stripHandover(name string, j job, terms []string) ([]string, []string) {
	if !slices.Contains(terms, "!cancelled()") {
		return terms, nil
	}
	var problems []string
	drop := map[string]bool{"!cancelled()": true}
	for _, need := range j.Needs {
		want := "needs." + need + ".result == 'success'"
		if need == "toolchain" {
			want = toolchainHandover
		}
		if !slices.Contains(terms, want) {
			problems = append(problems, fmt.Sprintf("%s has !cancelled() but no %q term, so it runs after %s fails", name, want, need))
		}
		drop[want] = true
	}
	var out []string
	for _, t := range terms {
		if !drop[t] {
			out = append(out, t)
		}
	}
	return out, problems
}

// componentScope matches the v1.86 component scope term of a code-tier Go
// job: it runs when a Go path changed, or (with declared components) when a
// Go path or one of its components did.
var componentScope = regexp.MustCompile(`^needs\.preflight\.outputs\.go_paths != 'false'$|^\(needs\.preflight\.outputs\.go_paths != 'false'( \|\| contains\(needs\.preflight\.outputs\.components, ',[a-z0-9-]+,'\))+\)$`)

// sameTerms reports whether got holds exactly the terms of want plus any of
// the optional ones, each once, in any order.
func sameTerms(got []string, want string, optional ...string) bool {
	need := andTerms(want)
	seen := map[string]bool{}
	for _, t := range got {
		if seen[t] {
			return false
		}
		seen[t] = true
		if !slices.Contains(need, t) && !slices.Contains(optional, t) {
			return false
		}
	}
	for _, t := range need {
		if !seen[t] {
			return false
		}
	}
	return true
}

// callsLocalWorkflow reports whether j is a reusable-workflow caller of a
// workflow in this repository. GitHub refuses timeout-minutes (and runs-on)
// on a `uses:` job (ci-template v1.81's failure-issue job is one); the bound
// belongs to the called workflow's own jobs, which TestCIJobsAreBounded reads.
func callsLocalWorkflow(j job) bool {
	return strings.HasPrefix(j.Uses, localWorkflowPrefix)
}

// gateLine matches one `check <job> "${{ needs.<job>.result }}" <tier>` line
// of CI Gate's script.
var gateLine = regexp.MustCompile(
	`^check\s+(\S+)\s+"\$\{\{ needs\.([A-Za-z0-9_-]+)\.result \}\}"\s+(\S+)(?:\s+#.*)?$`)

type workflow struct {
	On struct {
		PullRequest struct {
			Types []string `yaml:"types"`
		} `yaml:"pull_request"`
	} `yaml:"on"`
	Env  map[string]string `yaml:"env"`
	Jobs map[string]job    `yaml:"jobs"`
}

type job struct {
	If             string    `yaml:"if"`
	Needs          needsList `yaml:"needs"`
	TimeoutMinutes int       `yaml:"timeout-minutes"`
	Uses           string    `yaml:"uses"`
	// Strategy keeps the matrix as a node: a matrix may be a mapping or an
	// expression, and its include values may carry the shell a step runs
	// (#2837's nested-module-test legs), which boundProblems reads too.
	Strategy struct {
		Matrix yaml.Node `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []struct {
		If  string            `yaml:"if"`
		Env map[string]string `yaml:"env"`
		Run string            `yaml:"run"`
	} `yaml:"steps"`
}

// needsList accepts both forms of `needs:`, a single job or a list.
type needsList []string

func (n *needsList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode {
		*n = needsList{node.Value}
		return nil
	}
	var list []string
	if err := node.Decode(&list); err != nil {
		return err
	}
	*n = list
	return nil
}

func parseWorkflow(t *testing.T, data []byte) workflow {
	t.Helper()
	var wf workflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	return wf
}

// collapse joins s's fields with single spaces.
func collapse(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// condition is a job's if: with its whitespace collapsed and any ${{ }}
// around the whole expression removed, so both spellings compare equal.
func condition(s string) string {
	c := collapse(s)
	if strings.HasPrefix(c, "${{ ") && strings.HasSuffix(c, " }}") {
		return strings.TrimSuffix(strings.TrimPrefix(c, "${{ "), " }}")
	}
	return c
}

// gateTiers reads the check lines out of CI Gate's steps, mapping each job
// to its tier and reporting any line that starts with `check ` but does not
// have the expected shape, and a FULL_TIER that is not the full-tier if:.
func gateTiers(gate job) (map[string]string, []string) {
	tiers := map[string]string{}
	var problems []string
	fullTier, nightly, draft := "", "", ""
	for _, step := range gate.Steps {
		if v, ok := step.Env["FULL_TIER"]; ok {
			fullTier = collapse(v)
		}
		if v, ok := step.Env["NIGHTLY"]; ok {
			nightly = collapse(v)
		}
		if v, ok := step.Env["DRAFT"]; ok {
			draft = collapse(v)
		}
		for _, raw := range strings.Split(step.Run, "\n") {
			line := strings.TrimSpace(raw)
			if !strings.HasPrefix(line, "check ") {
				continue
			}
			m := gateLine.FindStringSubmatch(line)
			if m == nil {
				problems = append(problems, fmt.Sprintf("CI Gate line %q is malformed", line))
				continue
			}
			name, ref, tier := m[1], m[2], m[3]
			if tier != "pr" && tier != "code" && tier != "scoped" && tier != "full" && tier != "nightly" && tier != "diff" && tier != "once" && tier != "sweep" && tier != "paths" {
				problems = append(problems, fmt.Sprintf("CI Gate tags %s %q, want pr, sweep, code, scoped, full, nightly, diff, once or paths", name, tier))
			}
			if name != ref {
				problems = append(problems, fmt.Sprintf("CI Gate line for %s reads needs.%s.result", name, ref))
			}
			if _, dup := tiers[name]; dup {
				problems = append(problems, fmt.Sprintf("CI Gate checks %s twice", name))
			}
			tiers[name] = tier
		}
	}
	if want := "${{ env.CI_FULL_TIER }}"; fullTier != want {
		problems = append(problems, fmt.Sprintf("CI Gate FULL_TIER is %q, want %q", fullTier, want))
	}
	if want := "${{ " + nightlyIf + " }}"; nightly != want {
		problems = append(problems, fmt.Sprintf("CI Gate NIGHTLY is %q, want %q", nightly, want))
	}
	if draft != gateDraft {
		problems = append(problems, fmt.Sprintf("CI Gate DRAFT is %q, want %q", draft, gateDraft))
	}
	return tiers, problems
}

// tierProblems lists every way wf breaks the tier contract.
func tierProblems(wf workflow) []string {
	gate, ok := wf.Jobs[gateJob]
	if !ok {
		return []string{"no " + gateJob + " job"}
	}
	tiers, problems := gateTiers(gate)
	queueRuns := gateQueueRuns(gate)

	if got, want := collapse(wf.Env["CI_FULL_TIER"]), "${{ "+fullTierEnv+" }}"; got != want {
		problems = append(problems, fmt.Sprintf("env.CI_FULL_TIER is %q, want %q", got, want))
	}

	if slices.Contains(wf.On.PullRequest.Types, "labeled") {
		problems = append(problems, "on.pull_request.types has labeled, so every label change restarts the PR's run")
	}

	names := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		// ci-template v1.81: the failure-issue job needs the gate, so it
		// reports after it and is neither in its needs nor checked by it
		// (checked below).
		if name != gateJob && !reportsAfterGate(name, wf.Jobs[name]) && !runsOutsideGate(name, wf.Jobs[name]) {
			names = append(names, name)
		}
	}
	sort.Strings(names)

	for _, name := range names {
		j := wf.Jobs[name]
		if !slices.Contains(gate.Needs, name) {
			problems = append(problems, fmt.Sprintf("%s is not in %s needs", name, gateJob))
		}
		tier, ok := tiers[name]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s has no check line in CI Gate", name))
			continue
		}
		cond := condition(j.If)
		guarded := slices.Contains(j.Needs, scheduleGuardJob)
		if guarded {
			skip := mqSkip(name)
			if cond == strings.TrimPrefix(skip, " && ") {
				cond = "" // the if: is the merge queue skip alone (static-analysis)
			}
			cond = strings.TrimSuffix(cond, skip)
		}
		// ci-template v1.85: a consumer's if: opens with the handover
		// status prefix; the tier is judged on the terms after it.
		terms, handover := stripHandover(name, j, andTerms(cond))
		problems = append(problems, handover...)
		// #3841: a job CI Gate lets a short pull request run skip carries the
		// term that skips it there, or is full tier; no other job carries it.
		listed, own := slices.Contains(queueRuns, name), slices.Contains(terms, notShortPR)
		switch {
		case own && !listed:
			problems = append(problems, fmt.Sprintf("%s skips on a short pull request run but queue_runs does not name it", name))
		case listed && !own && tier != "full":
			problems = append(problems, fmt.Sprintf("queue_runs names %s but its if: has no %q", name, notShortPR))
		case own:
			i := slices.Index(terms, notShortPR)
			terms = slices.Delete(slices.Clone(terms), i, i+1)
		}
		switch tier {
		case "diff":
			if !guarded || !sameTerms(terms, diffIf) {
				problems = append(problems, fmt.Sprintf("%s is tagged diff but its if: is %q, want %q with %s in its needs", name, cond, diffIf, scheduleGuardJob))
			}
		case "once":
			// v1.85: the toolchain job builds the image once, on a
			// registry miss, for a run that goes ahead; a skip (a hit)
			// passes the gate.
			if !guarded || !slices.Contains(terms, verdictRun) || !slices.Contains(terms, "needs.preflight.outputs.toolchain_hit == 'false'") {
				problems = append(problems, fmt.Sprintf("%s is tagged once but its if: is %q, want %q and a toolchain_hit == 'false' term with %s in its needs", name, cond, verdictRun, scheduleGuardJob))
			}
		case "paths":
			if !guarded || !sameTerms(terms, pathsIf) {
				problems = append(problems, fmt.Sprintf("%s is tagged paths but its if: is %q, want %q with %s in its needs", name, cond, pathsIf, scheduleGuardJob))
			}
		case "full":
			if !sameTerms(terms, fullTierJobIf) && (!guarded || !sameTerms(terms, fullTierJobIf+" && "+verdictRun, integrationPaths, docsPushSkip)) {
				problems = append(problems, fmt.Sprintf("%s is tagged full but its if: is %q, want %q", name, cond, fullTierJobIf))
			}
		case "nightly":
			if !sameTerms(terms, nightlyIf) && (!guarded || !sameTerms(terms, guardedNightlyIf)) {
				problems = append(problems, fmt.Sprintf("%s is tagged nightly but its if: is %q, want %q", name, cond, nightlyIf))
			}
		case "scoped":
			if !guarded || !sameTerms(terms, scopedIf) {
				problems = append(problems, fmt.Sprintf("%s is tagged scoped but its if: is %q, want %q with %s in its needs", name, cond, scopedIf, scheduleGuardJob))
			}
		case "code":
			// v1.86: a Go job may also carry the draft term and one
			// component scope term (go_paths or one of its components).
			scoped := slices.DeleteFunc(slices.Clone(terms), componentScope.MatchString)
			if !guarded || len(terms)-len(scoped) > 1 || !sameTerms(scoped, codeIf, draftIf) {
				problems = append(problems, fmt.Sprintf("%s is tagged code but its if: is %q, want %q with %s in its needs", name, cond, codeIf, scheduleGuardJob))
			}
			for _, need := range j.Needs {
				if t := tiers[need]; t == "full" || t == "nightly" {
					problems = append(problems, fmt.Sprintf("code-tier %s needs %s-tier %s", name, t, need))
				}
			}
		case "sweep":
			// v1.87.0 (static-analysis): a pr job on every event but a
			// docs-only push to main, on which alone CI Gate accepts its skip.
			if !guarded || !sameTerms(terms, verdictRun+" && "+draftIf+" && "+docsPushSkip) {
				problems = append(problems, fmt.Sprintf("%s is tagged sweep but its if: is %q, want %q, %q and %q with %s in its needs", name, cond, verdictRun, draftIf, docsPushSkip, scheduleGuardJob))
			}
			for _, need := range j.Needs {
				if t := tiers[need]; t == "full" || t == "nightly" || t == "code" {
					problems = append(problems, fmt.Sprintf("sweep-tier %s needs %s-tier %s", name, t, need))
				}
			}
		case "pr":
			guardedPR := guarded && sameTerms(terms, verdictRun, draftIf)
			switch {
			// v1.67 (DS-11073): preflight has no if:; its hold step holds a
			// draft (verdict `held`) and every other job skips with it.
			case len(terms) == 0 && len(j.Needs) == 0 && name != scheduleGuardJob:
				problems = append(problems, fmt.Sprintf("%s is tagged pr but has no if: %q and needs no job, so it runs on a draft", name, draftIf))
			case len(terms) != 0 && !sameTerms(terms, draftIf) && !guardedPR:
				problems = append(problems, fmt.Sprintf("%s is tagged pr but its if: is %q, want %q or none", name, cond, draftIf))
			}
			for _, need := range j.Needs {
				// A code job skips on a docs-only PR, and a pr job that
				// needs it would skip with it.
				if t := tiers[need]; t == "full" || t == "nightly" || t == "code" {
					problems = append(problems, fmt.Sprintf("pr-tier %s needs %s-tier %s", name, t, need))
				}
			}
		}
	}

	for name := range tiers {
		if j, ok := wf.Jobs[name]; !ok || name == gateJob || reportsAfterGate(name, j) {
			problems = append(problems, fmt.Sprintf("CI Gate checks %s, which is not a gated job", name))
		}
	}
	for _, need := range gate.Needs {
		j, ok := wf.Jobs[need]
		if !ok {
			problems = append(problems, fmt.Sprintf("%s needs %s, which is not a job", gateJob, need))
		} else if reportsAfterGate(need, j) {
			problems = append(problems, fmt.Sprintf("%s needs %s, which needs it", gateJob, need))
		}
	}
	return problems
}

// untimedJobs are the ci-template's own jobs that carry no timeout-minutes in
// the canonical go-quicraft ci.yml, which go-xkms's matches outside its
// CUSTOMIZE blocks (#1558). Each runs only short shell steps (a diff, greps,
// the gate's result check) and builds or tests nothing. The v1.34 preflight
// job is one: the diff, the schedule guard's curl calls, each bounded by
// --max-time, and the architecture gates' greps.
var untimedJobs = map[string]bool{
	scheduleGuardJob: true,
	gateJob:          true,
}

// releasabilityRef is how the ci-template's docs-only releasability step
// (v1.26.1) names its go test arguments. The step runs only when the
// workflow's RELEASABILITY_TEST is set, so its -timeout belongs in that value.
const releasabilityRef = "$RELEASABILITY_TEST"

// boundProblems reports every job without a timeout-minutes, other than
// untimedJobs and callers of a local reusable workflow (callsLocalWorkflow,
// ci-template v1.81), and every go test invocation without a -timeout
// (#1587): an unbounded job or test binary hangs until the runner's implicit
// limit instead of failing. A line naming releasabilityRef is read with the
// workflow's value in its place, and skipped when that value is empty.
func boundProblems(wf workflow) []string {
	releasability := wf.Env["RELEASABILITY_TEST"]
	names := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		names = append(names, name)
	}
	sort.Strings(names)

	var problems []string
	for _, name := range names {
		j := wf.Jobs[name]
		if j.TimeoutMinutes <= 0 && !untimedJobs[name] && !callsLocalWorkflow(j) {
			problems = append(problems, fmt.Sprintf("%s has no timeout-minutes", name))
		}
		runs := matrixIncludeValues(j.Strategy.Matrix)
		for _, step := range j.Steps {
			runs = append(runs, step.Run)
		}
		for _, run := range runs {
			for _, line := range strings.Split(run, "\n") {
				line = strings.TrimSpace(line)
				if strings.HasPrefix(line, "#") || !strings.Contains(line, "go test ") {
					continue
				}
				if strings.Contains(line, releasabilityRef) {
					if releasability == "" {
						continue
					}
					line = strings.ReplaceAll(line, releasabilityRef, releasability)
				}
				if !strings.Contains(line, "-timeout ") {
					problems = append(problems, fmt.Sprintf("%s runs go test without -timeout: %q", name, line))
				}
			}
		}
	}
	return problems
}

// matrixIncludeValues returns every string value of a job's
// strategy.matrix.include entries, in order. A step that runs a matrix value
// (`run: ${{ matrix.run }}` or through an env) runs that shell, so its go
// test lines are bounded like a step's own (#2837). A matrix written as an
// expression has no include list to read.
func matrixIncludeValues(matrix yaml.Node) []string {
	if matrix.Kind != yaml.MappingNode {
		return nil
	}
	var values []string
	for i := 0; i+1 < len(matrix.Content); i += 2 {
		if matrix.Content[i].Value != "include" || matrix.Content[i+1].Kind != yaml.SequenceNode {
			continue
		}
		for _, entry := range matrix.Content[i+1].Content {
			if entry.Kind != yaml.MappingNode {
				continue
			}
			for k := 1; k < len(entry.Content); k += 2 {
				if v := entry.Content[k]; v.Kind == yaml.ScalarNode {
					values = append(values, v.Value)
				}
			}
		}
	}
	return values
}

func TestCIGateTiersMatchTheJobs(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	wf := parseWorkflow(t, data)
	if len(wf.Jobs) < 2 {
		t.Fatalf("%s parsed to %d jobs; the parser is not reading it", ciWorkflow, len(wf.Jobs))
	}
	for _, p := range tierProblems(wf) {
		t.Error(p)
	}
}

// fixture is a minimal workflow that satisfies the contract; each case below
// breaks it in one way.
const fixture = `
on:
  pull_request:
    types: [opened, synchronize, reopened]
env:
  CI_FULL_TIER: ${{ (github.event_name != 'pull_request' && (github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main')) || contains(github.event.pull_request.labels.*.name, 'ci:full') }}
  RELEASABILITY_TEST: ""
jobs:
  lint:
    runs-on: x
    if: ${{ !github.event.pull_request.draft }}
    timeout-minutes: 10
  build:
    needs: [lint]
    timeout-minutes: 20
    steps:
      - run: |
          # go test is bounded below
          go test -timeout 15m ./...
          go test -count=1 $RELEASABILITY_TEST
  race:
    needs: [build]
    if: >-
      ${{ (github.event_name != 'pull_request' ||
      contains(github.event.pull_request.labels.*.name, 'ci:full')) && !github.event.pull_request.draft }}
    timeout-minutes: 30
  soak:
    needs: [preflight]
    if: ${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && needs.preflight.outputs.verdict == 'run' }}
    timeout-minutes: 60
  lint-gates:
    needs: [preflight]
    if: ${{ !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.lint_gates != 'false' }}
    timeout-minutes: 45
  gitleaks:
    needs: [preflight]
    if: ${{ (github.event_name == 'pull_request' || github.event_name == 'merge_group') && !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' && !contains(needs.preflight.outputs.mq_skip, ',gitleaks,') }}
    timeout-minutes: 10
  preflight:
    if: ${{ !github.event.pull_request.draft }}
  ci-gate:
    if: always()
    needs: [lint, build, race, soak, lint-gates, gitleaks, preflight]
    timeout-minutes: 5
    steps:
      - env:
          FULL_TIER: ${{ env.CI_FULL_TIER }}
          NIGHTLY: ${{ github.event_name == 'schedule' || github.event_name == 'workflow_dispatch' }}
          DRAFT: ${{ github.event.pull_request.draft == true }}
        run: |
          check lint  "${{ needs.lint.result }}" pr
          check build "${{ needs.build.result }}" pr
          check race  "${{ needs.race.result }}" full
          check soak  "${{ needs.soak.result }}" nightly
          check lint-gates "${{ needs.lint-gates.result }}" scoped
          check gitleaks "${{ needs.gitleaks.result }}" diff   # v1.80
          check preflight "${{ needs.preflight.result }}" pr
  failure-issue:
    needs: [lint, build, race, soak, lint-gates, gitleaks, preflight, ci-gate]
    if: ${{ always() && github.event_name == 'schedule' }}
    permissions:
      issues: write
    uses: ./.github/workflows/failure-issue.yml
`

func TestCIGateTiersCatchEachMismatch(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"none", "", "", ""},
		{"full job tagged pr", `"${{ needs.race.result }}" full`, `"${{ needs.race.result }}" pr`, "race is tagged pr but its if:"},
		{"scoped job off the short run, unlisted", " && needs.preflight.outputs.lint_gates != 'false' }}", " && needs.preflight.outputs.lint_gates != 'false' && " + notShortPR + " }}", "queue_runs does not name it"},
		{"listed job without the short run term", "          check lint  ", "          queue_runs() {\n            case \"$1\" in\n              lint-gates) return 0;;\n            esac\n            return 1\n          }\n          check lint  ", "queue_runs names lint-gates but its if:"},
		{"pr job tagged full", `"${{ needs.build.result }}" pr`, `"${{ needs.build.result }}" full`, "build is tagged full but its if:"},
		{"pr job with an if", "needs: [lint]\n", "needs: [lint]\n    if: github.event_name == 'push'\n", "build is tagged pr but its if:"},
		{"job missing from the gate", "          check race  \"${{ needs.race.result }}\" full\n", "", "race has no check line in CI Gate"},
		{"job missing from gate needs", "needs: [lint, build, race, soak, lint-gates, gitleaks, preflight]", "needs: [lint, build, soak, lint-gates, gitleaks, preflight]", "race is not in ci-gate needs"},
		{"scoped job with the merge queue skip", " && needs.preflight.outputs.lint_gates != 'false' }}", " && needs.preflight.outputs.lint_gates != 'false' && !contains(needs.preflight.outputs.mq_skip, ',lint-gates,') }}", ""},
		{"merge queue skip keyed to another job", " && needs.preflight.outputs.lint_gates != 'false' }}", " && needs.preflight.outputs.lint_gates != 'false' && !contains(needs.preflight.outputs.mq_skip, ',lint,') }}", "lint-gates is tagged scoped but its if:"},
		{"merge queue skip without needing the guard", "    if: ${{ !github.event.pull_request.draft }}\n    timeout-minutes: 10\n  build:", "    if: ${{ !github.event.pull_request.draft && !contains(needs.preflight.outputs.mq_skip, ',lint,') }}\n    timeout-minutes: 10\n  build:", "lint is tagged pr but its if:"},
		{"pr job whose if is the merge queue skip alone", "needs: [lint]\n", "needs: [lint, preflight]\n    if: ${{ !contains(needs.preflight.outputs.mq_skip, ',build,') }}\n", ""},
		{"diff job on every event", "(github.event_name == 'pull_request' || github.event_name == 'merge_group') && ", "", "gitleaks is tagged diff but its if:"},
		{"diff job without the guard in needs", "  gitleaks:\n    needs: [preflight]\n", "  gitleaks:\n", "gitleaks is tagged diff but its if:"},
		{"diff tag on a scoped job", `"${{ needs.lint-gates.result }}" scoped`, `"${{ needs.lint-gates.result }}" diff`, "lint-gates is tagged diff but its if:"},
		{"scoped job tagged paths", `"${{ needs.lint-gates.result }}" scoped`, `"${{ needs.lint-gates.result }}" paths`, "lint-gates is tagged paths but its if:"},
		{"unknown tier", `"${{ needs.build.result }}" pr`, `"${{ needs.build.result }}" fast`, `tags build "fast"`},
		{"tier missing", `"${{ needs.build.result }}" pr`, `"${{ needs.build.result }}"`, "is malformed"},
		{"line reads another job", `build "${{ needs.build.result }}"`, `build "${{ needs.race.result }}"`, "reads needs.race.result"},
		{"pr job needs a full job", "needs: [lint]\n", "needs: [lint, race]\n", "pr-tier build needs full-tier race"},
		{"pr job needs a nightly job", "needs: [lint]\n", "needs: [lint, soak]\n", "pr-tier build needs nightly-tier soak"},
		{"code job without the docs-only skip", `"${{ needs.build.result }}" pr`, `"${{ needs.build.result }}" code`, "build is tagged code but its if:"},
		{"pr job needs a code job", `"${{ needs.lint.result }}" pr`, `"${{ needs.lint.result }}" code`, "pr-tier build needs code-tier lint"},
		{"labeled trigger", "reopened]", "reopened, labeled]", "has labeled"},
		{"label missing from full if", " ||\n      contains(github.event.pull_request.labels.*.name, 'ci:full'))", ")", "race is tagged full but its if:"},
		{"full job without the draft guard", ")) && !github.event.pull_request.draft }}", ")) }}", "race is tagged full but its if:"},
		{"pr job without the draft guard or a need", "    if: ${{ !github.event.pull_request.draft }}\n", "", "lint is tagged pr but has no if:"},
		{"CI Gate without DRAFT", "          DRAFT: ${{ github.event.pull_request.draft == true }}\n", "", "CI Gate DRAFT is"},
		{"nightly job with another if", "if: ${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && needs.preflight.outputs.verdict == 'run' }}", "if: ${{ github.event_name == 'schedule' }}", "soak is tagged nightly but its if:"},
		{"nightly job under the guard without needing it", "    needs: [preflight]\n    if: ${{ (github.event_name == 'schedule'", "    if: ${{ (github.event_name == 'schedule'", "soak is tagged nightly but its if:"},
		{"nightly job with the v1.29.3 guard clause", "if: ${{ (github.event_name == 'schedule' || github.event_name == 'workflow_dispatch') && needs.preflight.outputs.verdict == 'run' }}", "if: ${{ (github.event_name == 'schedule' && needs.preflight.outputs.verdict == 'run') || github.event_name == 'workflow_dispatch' }}", "soak is tagged nightly but its if:"},
		{"full job under the guard without needing it", ")) && !github.event.pull_request.draft }}", ")) && !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' }}", "race is tagged full but its if:"},
		{"full job with integration_paths but no guard", ")) && !github.event.pull_request.draft }}", ")) && !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.integration_paths != 'false' }}", "race is tagged full but its if:"},
		{"full job with integration_paths and no verdict", ")) && !github.event.pull_request.draft }}", ")) && !github.event.pull_request.draft && needs.preflight.outputs.integration_paths != 'false' }}", "race is tagged full but its if:"},
		{"full job under the guard", "    needs: [build]\n    if: >-", "    needs: [build, preflight]\n    if: >-", ""},
		{"full job that skips on a docs-only push", "    needs: [build]\n    if: >-\n      ${{ (github.event_name", "    needs: [build, preflight]\n    if: >-\n      ${{ needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.docs_push != 'true' && (github.event_name", ""},
		{"full job with docs_push but no guard", "    if: >-\n      ${{ (github.event_name", "    if: >-\n      ${{ needs.preflight.outputs.docs_push != 'true' && (github.event_name", "race is tagged full but its if:"},
		{"sweep job without the docs-only push skip", `"${{ needs.build.result }}" pr`, `"${{ needs.build.result }}" sweep`, "build is tagged sweep but its if:"},
		{"pr job with the docs-only push skip", "needs: [lint]\n", "needs: [lint, preflight]\n    if: ${{ !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.docs_push != 'true' }}\n", "build is tagged pr but its if:"},
		{"pr job under the guard", "needs: [lint]\n", "needs: [lint, preflight]\n    if: ${{ !github.event.pull_request.draft && needs.preflight.outputs.verdict == 'run' }}\n", ""},
		{"pr job with the v1.29.3 guard clause", "needs: [lint]\n", "needs: [lint, preflight]\n    if: ${{ !github.event.pull_request.draft && (github.event_name != 'schedule' || needs.preflight.outputs.verdict == 'run') }}\n", "build is tagged pr but its if:"},
		{"pr job with a guard clause but no draft guard", "needs: [lint]\n", "needs: [lint, preflight]\n    if: ${{ github.event_name != 'schedule' }}\n", "build is tagged pr but its if:"},
		{"scoped job without its path scope", " && needs.preflight.outputs.lint_gates != 'false' }}", " }}", "lint-gates is tagged scoped but its if:"},
		{"scoped job without the guard in needs", "  lint-gates:\n    needs: [preflight]\n", "  lint-gates:\n", "lint-gates is tagged scoped but its if:"},
		{"scoped job tagged pr", `"${{ needs.lint-gates.result }}" scoped`, `"${{ needs.lint-gates.result }}" pr`, "lint-gates is tagged pr but its if:"},
		{"FULL_TIER not read from CI_FULL_TIER", "FULL_TIER: ${{ env.CI_FULL_TIER }}", "FULL_TIER: ${{ github.event_name != 'pull_request' }}", "CI Gate FULL_TIER is"},
		{"CI_FULL_TIER drifts from the full tier", "CI_FULL_TIER: ${{ (github.event_name != 'pull_request' &&", "CI_FULL_TIER: ${{ (github.event_name == 'push' &&", "env.CI_FULL_TIER is"},
		{"CI_FULL_TIER takes a dispatch off main", "CI_FULL_TIER: ${{ (github.event_name != 'pull_request' && (github.event_name != 'workflow_dispatch' || github.ref == 'refs/heads/main'))", "CI_FULL_TIER: ${{ (github.event_name != 'pull_request')", "env.CI_FULL_TIER is"},
		{"NIGHTLY drifts from the nightly if", "NIGHTLY: ${{ github.event_name == 'schedule' || ", "NIGHTLY: ${{ ", "CI Gate NIGHTLY is"},
		// ci-template v1.81: only the failure-issue caller that needs the
		// gate reports after it.
		{"failure-issue checked by the gate", "          check preflight \"${{ needs.preflight.result }}\" pr\n", "          check preflight \"${{ needs.preflight.result }}\" pr\n          check failure-issue \"${{ needs.failure-issue.result }}\" pr\n", "CI Gate checks failure-issue, which is not a gated job"},
		{"gate needs failure-issue", "needs: [lint, build, race, soak, lint-gates, gitleaks, preflight]", "needs: [lint, build, race, soak, lint-gates, gitleaks, preflight, failure-issue]", "ci-gate needs failure-issue, which needs it"},
		{"failure-issue that does not need the gate", "preflight, ci-gate]", "preflight]", "failure-issue is not in ci-gate needs"},
		{"failure-issue that runs steps", "    uses: ./.github/workflows/failure-issue.yml\n", "    runs-on: x\n", "failure-issue is not in ci-gate needs"},
		{"failure-issue that calls another workflow", "uses: ./.github/workflows/failure-issue.yml", "uses: ./.github/workflows/scans.yml", "failure-issue is not in ci-gate needs"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := fixture
			if tc.old != "" {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("fixture has no %q to replace", tc.old)
				}
				src = strings.Replace(src, tc.old, tc.new, 1)
			}
			problems := tierProblems(parseWorkflow(t, []byte(src)))
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("valid fixture reported %q", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %q", tc.want, problems)
		})
	}
}

func TestCIJobsAreBounded(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	wf := parseWorkflow(t, data)
	for _, p := range boundProblems(wf) {
		t.Error(p)
	}
	// A caller of a local reusable workflow carries no timeout-minutes
	// (ci-template v1.81's failure-issue job), so the called workflow's own
	// jobs must be bounded.
	called := map[string]bool{}
	for _, j := range wf.Jobs {
		if callsLocalWorkflow(j) {
			called[j.Uses] = true
		}
	}
	for uses := range called {
		path := "../../" + strings.TrimPrefix(uses, "./")
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		for _, p := range boundProblems(parseWorkflow(t, b)) {
			t.Errorf("%s: %s", path, p)
		}
	}
}

func TestCIBoundsCatchEachMissingBound(t *testing.T) {
	cases := []struct {
		name string
		old  string
		new  string
		want string
	}{
		{"none", "", "", ""},
		{"job without timeout-minutes", "    timeout-minutes: 30\n", "", "race has no timeout-minutes"},
		{"template job without timeout-minutes is exempt", "    timeout-minutes: 5\n", "", ""},
		// ci-template v1.81: a `uses:` job cannot carry timeout-minutes; a
		// job that runs steps can.
		{"failure-issue that runs steps without timeout-minutes", "    uses: ./.github/workflows/failure-issue.yml\n", "    runs-on: x\n", "failure-issue has no timeout-minutes"},
		{"caller of a remote workflow without timeout-minutes", "uses: ./.github/workflows/failure-issue.yml", "uses: example/repo/.github/workflows/x.yml@v1", "failure-issue has no timeout-minutes"},
		{"go test without -timeout", "go test -timeout 15m ./...", "go test ./...", "build runs go test without -timeout"},
		{"matrix leg's go test without -timeout", "    timeout-minutes: 30\n", "    timeout-minutes: 30\n    strategy:\n      matrix:\n        include:\n          - leg: a\n            run: |\n              cd a\n              go test -race ./...\n", "race runs go test without -timeout"},
		{"matrix leg's go test with -timeout", "    timeout-minutes: 30\n", "    timeout-minutes: 30\n    strategy:\n      matrix:\n        include:\n          - leg: a\n            run: go test -timeout 5m ./...\n", ""},
		{"matrix as an expression", "    timeout-minutes: 30\n", "    timeout-minutes: 30\n    strategy:\n      matrix: ${{ fromJSON(needs.build.outputs.legs) }}\n", ""},
		{"releasability test set without -timeout", `RELEASABILITY_TEST: ""`, `RELEASABILITY_TEST: "./test/releasability/..."`, "build runs go test without -timeout"},
		{"releasability test set with -timeout", `RELEASABILITY_TEST: ""`, `RELEASABILITY_TEST: "-timeout 5m ./test/releasability/..."`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := fixture
			if tc.old != "" {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("fixture has no %q to replace", tc.old)
				}
				src = strings.Replace(src, tc.old, tc.new, 1)
			}
			problems := boundProblems(parseWorkflow(t, []byte(src)))
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("valid fixture reported %q", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %q", tc.want, problems)
		})
	}
}

func TestCIGateTiersRejectAWorkflowWithoutAGate(t *testing.T) {
	wf := parseWorkflow(t, []byte("jobs:\n  build:\n    runs-on: x\n"))
	if got := tierProblems(wf); !slices.Equal(got, []string{"no ci-gate job"}) {
		t.Fatalf("got %q, want [no ci-gate job]", got)
	}
}
