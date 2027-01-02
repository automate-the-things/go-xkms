package buildgates

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The CI integration job runs one matrix shard per suite group, each through
// `make integration-test-shard-<n>`, so no single step reaches its time
// limit. These tests keep the shards, the full integration-test list and the
// job's matrix in step.

var (
	integrationShardRule = regexp.MustCompile(`(?m)^integration-test-shard-([A-Za-z0-9]+)[ \t]*:`)
	shardTargetVar       = regexp.MustCompile(`^[ \t]*([A-Za-z0-9_]+)[ \t]*(:=|\?=|\+=|=)(.*)$`)
)

// shardTestSetup are the prerequisites a shard shares with integration-test
// that are not suites. A shard loads the images the integration-images job
// built once for the run (#2525) instead of building them itself.
var shardTestSetup = []string{"clean-test-containers", "integration-images-pull"}

// imagesJob is the ci.yml job that runs `make integration-images` once per
// run and hands the images to every integration shard (#2525).
const imagesJob = "integration-images"

// isShardStep reports whether run is the integration group step (v1.80): it
// pulls the handed images and runs the group's $SUITES.
func isShardStep(run string) bool {
	return strings.Contains(run, "make "+strings.Join(shardTestSetup, " ")+" $SUITES ")
}

// handsImagesOver reports whether run finds or publishes the images the job
// hands to the shards. The release that ends a job (#3838) hands nothing over.
func handsImagesOver(run string) bool {
	return strings.Contains(strings.ReplaceAll(run, handoffReleaseCall, ""), "scripts/ci-registry.sh handoff ")
}

// wantShards is the integration matrix, balanced by measured suite time
// (#2525); nine groups since #3012, none over 10 min with its setup; group
// 10 runs the Kubernetes API server acceptance alone (#3488); group 11 holds
// three suites no gate ran before #3987.
var wantShards = []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11"}

// gatedSuites pins the integration-test shard of each suite a SPEC row names
// as its gate: the generic checks hold every suite of integration-test in a
// shard, but not that a row's suite is in integration-test at all.
// #3089 slice 2: virtual-tpm-appraisal runs in "Integration [integration image] (1)".
var gatedSuites = map[string]string{
	"integration-test-virtual-tpm-appraisal": "1",
	// SPEC row vtpm-instances: the named vTPM instances, run as root (#2888).
	"integration-test-vtpm-instances": "8",
	// SPEC row kubernetes-kms-plugin: acceptance against an unmodified
	// kube-apiserver of every supported minor (#3488).
	"integration-test-kubernetes": "10",
}

// integrationSuites returns the integration-test-* prerequisites of target.
func integrationSuites(mk, target string) ([]string, bool) {
	prereqs, ok := makePrerequisites(mk, target)
	if !ok {
		return nil, false
	}
	var out []string
	for _, p := range prereqs {
		if strings.HasPrefix(p, "integration-test-") {
			out = append(out, p)
		}
	}
	return out, true
}

// targetSpecificVars returns the target-specific variable assignments of
// target ("NAME op value"), sorted.
func targetSpecificVars(mk, target string) []string {
	var out []string
	for _, line := range strings.Split(mk, "\n") {
		rest, ok := strings.CutPrefix(line, target+":")
		if !ok {
			continue
		}
		if m := shardTargetVar.FindStringSubmatch(rest); m != nil {
			out = append(out, m[1]+" "+m[2]+" "+strings.TrimSpace(m[3]))
		}
	}
	sort.Strings(out)
	return out
}

type shardWorkflow struct {
	Jobs map[string]struct {
		Strategy struct {
			FailFast *bool `yaml:"fail-fast"`
			Matrix   struct {
				// v1.80: the integration groups, each a shard number and
				// the suites (Makefile targets) the group's job runs.
				Include []struct {
					Shard  any    `yaml:"shard"`
					Suites string `yaml:"suites"`
				} `yaml:"include"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Needs   needsList         `yaml:"needs"`
		If      string            `yaml:"if"`
		RunsOn  any               `yaml:"runs-on"`
		Env     map[string]string `yaml:"env"`
		Outputs map[string]string `yaml:"outputs"`
		Steps   []struct {
			ID    string            `yaml:"id"`
			If    string            `yaml:"if"`
			Shell string            `yaml:"shell"`
			Env   map[string]string `yaml:"env"`
			Run   string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// integrationShardProblems reports every way the Makefile's shard targets and
// the ci.yml integration job's matrix disagree with integration-test.
func integrationShardProblems(mk string, ci []byte) []string {
	var problems []string
	full, ok := integrationSuites(mk, "integration-test")
	if !ok || len(full) == 0 {
		return []string{"Makefile: no integration-test rule with integration-test-* suites"}
	}
	// #2961: a shard may name an integration-test suite or one of its
	// sub-suites (integration-test-pkcs11-module-all's), as a ci.yml group
	// may, so the Makefile shards and the groups are the same lists.
	inFull := map[string]bool{}
	var addTree func(s string, depth int)
	addTree = func(s string, depth int) {
		inFull[s] = true
		if depth > 8 {
			return
		}
		sub, _ := integrationSuites(mk, s)
		for _, x := range sub {
			addTree(x, depth+1)
		}
	}
	for _, s := range full {
		addTree(s, 0)
	}
	// leaves returns the suites s runs that name no integration-test-* suite.
	var leaves func(s string, depth int) []string
	leaves = func(s string, depth int) []string {
		sub, _ := integrationSuites(mk, s)
		if len(sub) == 0 || depth > 8 {
			return []string{s}
		}
		var out []string
		for _, x := range sub {
			out = append(out, leaves(x, depth+1)...)
		}
		return out
	}
	fullVars := targetSpecificVars(mk, "integration-test")

	var shards []string
	for _, m := range integrationShardRule.FindAllStringSubmatch(mk, -1) {
		if !slices.Contains(shards, m[1]) {
			shards = append(shards, m[1])
		}
	}
	if len(shards) == 0 {
		problems = append(problems, "Makefile: no integration-test-shard-<n> target")
	}
	owner := map[string]string{}
	leafOwner := map[string]string{}
	shardSuites := map[string][]string{}
	for _, n := range shards {
		target := "integration-test-shard-" + n
		prereqs, _ := makePrerequisites(mk, target)
		for _, s := range shardTestSetup {
			if !slices.Contains(prereqs, s) {
				problems = append(problems, fmt.Sprintf("%s: does not depend on %s", target, s))
			}
		}
		if slices.Contains(prereqs, "integration-images") {
			problems = append(problems, fmt.Sprintf("%s: builds integration-images itself; the %s job builds them once per run", target, imagesJob))
		}
		suites, _ := integrationSuites(mk, target)
		shardSuites[n] = suites
		if len(suites) == 0 {
			problems = append(problems, fmt.Sprintf("%s: runs no suite", target))
		}
		for _, s := range suites {
			if !inFull[s] {
				problems = append(problems, fmt.Sprintf("%s: names %s, which integration-test does not run", target, s))
			}
			if prev, dup := owner[s]; dup {
				problems = append(problems, fmt.Sprintf("%s: in both %s and %s", s, prev, target))
				continue
			}
			owner[s] = target
			// One make runs a shared sub-suite once, so a leaf may repeat
			// within a shard (pkcs11-compat-all and -openssl-all both name
			// pkcs11-openssl), never across two.
			for _, l := range leaves(s, 0) {
				if prev, dup := leafOwner[l]; dup && prev != target {
					problems = append(problems, fmt.Sprintf("%s: in both %s and %s", l, prev, target))
				}
				leafOwner[l] = target
			}
		}
		if slices.Contains(suites, "integration-test-challenges") && len(suites) != 1 {
			problems = append(problems, fmt.Sprintf("%s: integration-test-challenges must be alone in its shard, it has %q", target, suites))
		}
		if got := targetSpecificVars(mk, target); !slices.Equal(got, fullVars) {
			problems = append(problems, fmt.Sprintf("%s: target-specific variables %q, integration-test has %q", target, got, fullVars))
		}
	}
	var inShard func(s string, depth int) bool
	inShard = func(s string, depth int) bool {
		if _, ok := owner[s]; ok {
			return true
		}
		sub, _ := integrationSuites(mk, s)
		if len(sub) == 0 || depth > 8 {
			return false
		}
		for _, x := range sub {
			if !inShard(x, depth+1) {
				return false
			}
		}
		return true
	}
	for _, s := range full {
		if !inShard(s, 0) && len(shards) > 0 {
			problems = append(problems, fmt.Sprintf("%s: in integration-test but in no shard", s))
		}
	}

	var wf shardWorkflow
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		return append(problems, fmt.Sprintf("ci.yml: parse: %v", err))
	}
	job, ok := wf.Jobs["integration"]
	if !ok {
		return append(problems, "ci.yml: no integration job")
	}
	// v1.80: the integration job is a matrix of groups (shard + suites),
	// not the Makefile's shard targets. Every suite a group names must be a
	// Makefile target, and every suite of integration-test must be run by
	// some group, directly or through all of its own integration-test-*
	// suites (an aggregate target split over groups).
	inGroup := map[string]bool{}
	var groups []string
	for _, g := range job.Strategy.Matrix.Include {
		n := fmt.Sprint(g.Shard)
		if slices.Contains(groups, n) {
			problems = append(problems, fmt.Sprintf("ci.yml: integration group %s twice", n))
		}
		groups = append(groups, n)
		suites := strings.Fields(g.Suites)
		if len(suites) == 0 {
			problems = append(problems, fmt.Sprintf("ci.yml: integration group %s runs no suite", n))
		}
		for _, s := range suites {
			if _, ok := makePrerequisites(mk, s); !ok {
				problems = append(problems, fmt.Sprintf("ci.yml: integration group %s names %s, which is not a Makefile target", n, s))
			}
			inGroup[s] = true
		}
	}
	if len(groups) == 0 {
		problems = append(problems, "ci.yml: integration matrix has no include groups")
	}
	// #2961: each ci.yml group is the Makefile shard of its number, suite
	// for suite and in order, so integration-test-shard-<n> reproduces it.
	for _, g := range job.Strategy.Matrix.Include {
		n := fmt.Sprint(g.Shard)
		want, ok := shardSuites[n]
		if !ok {
			if len(shards) > 0 {
				problems = append(problems, fmt.Sprintf("ci.yml: integration group %s has no Makefile integration-test-shard-%s", n, n))
			}
			continue
		}
		if got := strings.Fields(g.Suites); !slices.Equal(got, want) {
			problems = append(problems, fmt.Sprintf("ci.yml: integration group %s runs %q, Makefile integration-test-shard-%s runs %q", n, got, n, want))
		}
	}
	for _, n := range shards {
		if !slices.Contains(groups, n) {
			problems = append(problems, fmt.Sprintf("ci.yml: no integration group %s for Makefile integration-test-shard-%s", n, n))
		}
	}
	var covered func(s string, depth int) bool
	covered = func(s string, depth int) bool {
		if inGroup[s] {
			return true
		}
		sub, _ := integrationSuites(mk, s)
		if len(sub) == 0 || depth > 8 {
			return false
		}
		for _, x := range sub {
			if !covered(x, depth+1) {
				return false
			}
		}
		return true
	}
	for _, s := range full {
		if !covered(s, 0) {
			problems = append(problems, fmt.Sprintf("ci.yml: %s is in integration-test but in no integration group", s))
		}
	}
	if job.Strategy.FailFast == nil || *job.Strategy.FailFast {
		problems = append(problems, "ci.yml: integration strategy must set fail-fast: false")
	}
	if !strings.Contains(job.Env["IT_PROJECT"], "${{ matrix.shard }}") {
		problems = append(problems, "ci.yml: integration IT_PROJECT must carry ${{ matrix.shard }}")
	}
	imgProblems, refsOutput := imagesJobProblems(wf, job.If, job.RunsOn, []string(job.Needs))
	wantBinding := "${{ needs." + imagesJob + ".outputs." + refsOutput + " }}"
	runs, handed := false, false
	for _, s := range job.Steps {
		if s.Env["SUITES"] == "${{ matrix.suites }}" && strings.Contains(s.Run, "make "+strings.Join(shardTestSetup, " ")+" $SUITES ") {
			runs = true
			handed = strings.Contains(s.Run, "INTEGRATION_IMAGE_REFS=")
			got, bound := s.Env["INTEGRATION_IMAGE_REFS"]
			switch {
			case !bound:
				problems = append(problems, "ci.yml: the shard step env does not bind INTEGRATION_IMAGE_REFS to the "+imagesJob+" job's refs output")
			case refsOutput != "" && strings.TrimSpace(got) != wantBinding:
				problems = append(problems, fmt.Sprintf("ci.yml: the shard step binds INTEGRATION_IMAGE_REFS to %q, want %q", got, wantBinding))
			}
		}
		if strings.Contains(s.Run, "make integration-test ") {
			problems = append(problems, "ci.yml: integration job runs the full make integration-test")
		}
		if strings.Contains(s.Run, "make integration-images ") {
			problems = append(problems, "ci.yml: integration job builds the images; the "+imagesJob+" job builds them once")
		}
	}
	if !runs {
		problems = append(problems, "ci.yml: integration job has no make "+strings.Join(shardTestSetup, " ")+" $SUITES step with SUITES: ${{ matrix.suites }}")
	} else if !handed {
		problems = append(problems, "ci.yml: the shard step does not pass INTEGRATION_IMAGE_REFS, the images the "+imagesJob+" job handed over")
	}
	return append(problems, imgProblems...)
}

// imagesJobProblems reports how the integration-images job fails to build the
// images once for the run, on the integration job's runners and condition,
// ahead of every shard.
// imagesJobProblems checks the job that builds the integration images once
// per run and hands them to the shards. It returns the problems and the
// name of the job output that carries the published refs ("" when there is
// none): the shards must bind INTEGRATION_IMAGE_REFS to that output.
func imagesJobProblems(wf shardWorkflow, itIf string, itRunsOn any, itNeeds []string) ([]string, string) {
	img, ok := wf.Jobs[imagesJob]
	if !ok {
		return []string{"ci.yml: no " + imagesJob + " job"}, ""
	}
	var problems []string
	if !slices.Contains(itNeeds, imagesJob) {
		problems = append(problems, fmt.Sprintf("ci.yml: integration needs %q, not %s", itNeeds, imagesJob))
	}
	if !slices.Contains([]string(img.Needs), "preflight") {
		problems = append(problems, "ci.yml: "+imagesJob+" does not need preflight")
	}
	// v1.80: the images job's merge queue skip key is its own name. v1.85:
	// integration's !cancelled() hand-over prefix carries one more result
	// term, for its integration-images need; the rest of the two match.
	itOwn := strings.Replace(itIf, "needs."+imagesJob+".result == 'success' && ", "", 1)
	if strings.Replace(img.If, mqSkip(imagesJob), mqSkip("integration"), 1) != itOwn {
		problems = append(problems, fmt.Sprintf("ci.yml: %s if %q, integration has %q", imagesJob, img.If, itIf))
	}
	if fmt.Sprint(img.RunsOn) != fmt.Sprint(itRunsOn) {
		problems = append(problems, fmt.Sprintf("ci.yml: %s runs-on %v, integration has %v", imagesJob, img.RunsOn, itRunsOn))
	}
	builds, publishID, publishes := false, "", false
	for _, s := range img.Steps {
		if strings.Contains(s.Run, "make integration-images ") {
			builds = true
		}
		if !handsImagesOver(s.Run) {
			continue
		}
		publishes, publishID = true, s.ID
		// A pipe into tr hides a failed or partial publish unless the
		// step runs bash with pipefail: with no shell set the runner uses
		// bash -e without pipefail.
		if s.Shell != "bash" {
			problems = append(problems, fmt.Sprintf("ci.yml: %s publish step shell %q, want bash", imagesJob, s.Shell))
		}
		if !strings.Contains(s.Run, "set -euo pipefail") {
			problems = append(problems, "ci.yml: "+imagesJob+" publish step does not set -euo pipefail; a failed publish would hand over no refs")
		}
	}
	if !builds {
		problems = append(problems, "ci.yml: "+imagesJob+" job runs no make integration-images step")
	}
	if !publishes {
		problems = append(problems, "ci.yml: "+imagesJob+" job hands nothing over (scripts/ci-registry.sh handoff)")
		return problems, ""
	}
	if publishID == "" {
		return append(problems, "ci.yml: "+imagesJob+" publish step has no id, so no job output can carry its refs"), ""
	}
	var refsOutput string
	prefix := "${{ steps." + publishID + ".outputs."
	for name, v := range img.Outputs {
		if strings.HasPrefix(strings.TrimSpace(v), prefix) {
			refsOutput = name
			break
		}
	}
	if refsOutput == "" {
		problems = append(problems, fmt.Sprintf("ci.yml: %s declares no output from its publish step %q (the refs the shards pull)", imagesJob, publishID))
	}
	return problems, refsOutput
}

func TestIntegrationShardsCoverIntegrationTest(t *testing.T) {
	mk := readMakefile(t)
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range integrationShardProblems(mk, ci) {
		t.Error(p)
	}
	if !regexp.MustCompile(`(?m)^INTEGRATION_SHARDS[ \t]*:=[ \t]*` + strings.Join(wantShards, " ") + `[ \t]*$`).MatchString(mk) {
		t.Errorf("Makefile must set INTEGRATION_SHARDS := %s", strings.Join(wantShards, " "))
	}
	full, _ := integrationSuites(mk, "integration-test")
	for suite, n := range gatedSuites {
		if !slices.Contains(full, suite) {
			t.Errorf("integration-test does not run %s", suite)
		}
		if got, _ := integrationSuites(mk, "integration-test-shard-"+n); !slices.Contains(got, suite) {
			t.Errorf("integration-test-shard-%s does not run %s; it runs %q", n, suite, got)
		}
	}
}

// TestIntegrationShardsPullTheHandedImages keeps the pull target a shard runs
// in step with the handoff: it loads the refs it is given, and with none (a
// local run, or a run that could not publish) builds the images itself.
func TestIntegrationShardsPullTheHandedImages(t *testing.T) {
	mk := readMakefile(t)
	if !regexp.MustCompile(`(?m)^\.PHONY:.*\bintegration-images-pull\b`).MatchString(mk) {
		t.Error("integration-images-pull must be a .PHONY target")
	}
	_, recipe, ok := makeRuleRecipe(mk, "integration-images-pull")
	if !ok {
		t.Fatal("Makefile has no integration-images-pull: rule")
	}
	body := strings.Join(recipe, "\n")
	for _, want := range []string{"scripts/ci-registry.sh handoff use", "$(INTEGRATION_IMAGE_REFS)", "integration-images"} {
		if !strings.Contains(body, want) {
			t.Errorf("integration-images-pull recipe does not carry %q: %q", want, recipe)
		}
	}
	prereqs, _, _ := makeRuleRecipe(mk, "integration-test")
	if !slices.Contains(prereqs, "integration-images") || slices.Contains(prereqs, "integration-images-pull") {
		t.Errorf("make integration-test must still build the images itself; prerequisites are %q", prereqs)
	}
}

func TestIntegrationShardProblems_CanFail(t *testing.T) {
	const full = "integration-test: clean-test-containers integration-images integration-test-a integration-test-challenges integration-test-b\n" +
		"integration-test: SUITE_BUILD :=\n" +
		"integration-test-a:\nintegration-test-b:\nintegration-test-challenges:\n"
	// splitB defines integration-test-b as two suites; it goes before full,
	// whose empty integration-test-b rule would otherwise be read first.
	const splitB = "integration-test-b: integration-test-b1 integration-test-b2\nintegration-test-b1:\nintegration-test-b2:\n"
	shard := func(n, suites string) string {
		return "integration-test-shard-" + n + ": clean-test-containers integration-images-pull " + suites + "\n" +
			"integration-test-shard-" + n + ": SUITE_BUILD :=\n"
	}
	const ci = "jobs:\n" +
		"  integration-images:\n    needs: preflight\n    if: ${{ c }}\n    runs-on: r\n" +
		"    outputs:\n      refs: ${{ steps.handoff.outputs.refs }}\n" +
		"    steps:\n      - run: make integration-images IT_PROJECT=x\n" +
		"      - id: handoff\n        shell: bash\n        run: |\n          set -euo pipefail\n          scripts/ci-registry.sh handoff publish a\n" +
		"  integration:\n    needs: [preflight, integration-images]\n    if: ${{ c }}\n    runs-on: r\n" +
		"    strategy:\n      fail-fast: false\n      matrix:\n        include:\n" +
		"          - shard: 1\n            suites: integration-test-a integration-test-b\n" +
		"          - shard: 2\n            suites: integration-test-challenges\n" +
		"    env:\n      IT_PROJECT: p-${{ matrix.shard }}\n" +
		"    steps:\n      - env:\n          SUITES: ${{ matrix.suites }}\n" +
		"          INTEGRATION_IMAGE_REFS: ${{ needs.integration-images.outputs.refs }}\n" +
		"        run: make clean-test-containers integration-images-pull $SUITES IT_PROJECT=x INTEGRATION_IMAGE_REFS=\"$INTEGRATION_IMAGE_REFS\"\n"
	good := full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges")
	if p := integrationShardProblems(good, []byte(ci)); len(p) != 0 {
		t.Fatalf("good layout: %q", p)
	}
	// A suite split over groups is covered when each of its suites is; the
	// Makefile shards name the same sub-suites as the groups (#2961).
	split := splitB + full +
		shard("1", "integration-test-a integration-test-b1") + shard("2", "integration-test-challenges") + shard("3", "integration-test-b2")
	splitCI := strings.Replace(ci, "suites: integration-test-a integration-test-b\n", "suites: integration-test-a integration-test-b1\n          - shard: 3\n            suites: integration-test-b2\n", 1)
	if p := integrationShardProblems(split, []byte(splitCI)); len(p) != 0 {
		t.Fatalf("split layout: %q", p)
	}
	// v1.80: each job carries its own merge queue skip key; the images job
	// keys on itself where integration keys on integration.
	keyed := strings.Replace(ci, "    if: ${{ c }}\n    runs-on: r\n    outputs:", "    if: ${{ c"+mqSkip(imagesJob)+" }}\n    runs-on: r\n    outputs:", 1)
	keyed = strings.Replace(keyed, "    needs: [preflight, integration-images]\n    if: ${{ c }}", "    needs: [preflight, integration-images]\n    if: ${{ c"+mqSkip("integration")+" }}", 1)
	if keyed == ci {
		t.Fatal("keyed layout: fixture not rewritten")
	}
	if p := integrationShardProblems(good, []byte(keyed)); len(p) != 0 {
		t.Fatalf("keyed layout: %q", p)
	}
	for name, tc := range map[string]struct{ mk, ci, want string }{
		"suite in no shard":          {full + shard("1", "integration-test-a") + shard("2", "integration-test-challenges"), ci, "in no shard"},
		"suite in two shards":        {full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges integration-test-b"), ci, "in both"},
		"challenges not alone":       {full + shard("1", "integration-test-a") + shard("2", "integration-test-challenges integration-test-b"), ci, "alone"},
		"suite not in full":          {full + shard("1", "integration-test-a integration-test-b integration-test-c") + shard("2", "integration-test-challenges"), ci, "does not run"},
		"suite in no group":          {good, strings.Replace(ci, "integration-test-a integration-test-b", "integration-test-a", 1), "integration-test-b is in integration-test but in no integration group"},
		"group names no target":      {good, strings.Replace(ci, "integration-test-a integration-test-b", "integration-test-a integration-test-b integration-test-z", 1), "not a Makefile target"},
		"group runs no suite":        {good, strings.Replace(ci, "suites: integration-test-challenges", "suites: \"\"", 1), "runs no suite"},
		"no groups":                  {good, strings.Replace(ci, "        include:\n", "        x:\n", 1), "no include groups"},
		"split suite partly covered": {splitB + full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges"), strings.Replace(ci, "integration-test-a integration-test-b", "integration-test-a integration-test-b1", 1), "integration-test-b is in integration-test but in no integration group"},
		"full suite in ci":           {good, strings.Replace(ci, "make clean-test-containers integration-images-pull $SUITES ", "make integration-test ", 1), "runs the full make integration-test"},
		"step not on the group":      {good, strings.Replace(ci, "${{ matrix.suites }}", "integration-test-a", 1), "no make clean-test-containers integration-images-pull $SUITES step"},
		"shared project":             {good, strings.Replace(ci, "p-${{ matrix.shard }}", "p", 1), "IT_PROJECT"},
		"group differs from shard":   {good, strings.Replace(ci, "suites: integration-test-a integration-test-b\n", "suites: integration-test-b integration-test-a\n", 1), "Makefile integration-test-shard-1 runs"},
		"group with no shard":        {good, strings.Replace(ci, "          - shard: 2\n", "          - shard: 3\n", 1), "has no Makefile integration-test-shard-3"},
		"sub-suite in two shards":    {splitB + full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges") + shard("3", "integration-test-b1"), ci, "integration-test-b1: in both"},
		"sub-suite of no suite":      {splitB + full + shard("1", "integration-test-a integration-test-b integration-test-b3") + shard("2", "integration-test-challenges"), ci, "does not run"},
		"shard lacks vars":           {full + "integration-test-shard-1: clean-test-containers integration-images-pull integration-test-a integration-test-b\n" + shard("2", "integration-test-challenges"), ci, "target-specific"},
		"shard builds images": {full + strings.Replace(shard("1", "integration-test-a integration-test-b"), "integration-images-pull", "integration-images", 1) +
			shard("2", "integration-test-challenges"), ci, "builds integration-images itself"},
		"shard skips pull":    {full + strings.Replace(shard("1", "integration-test-a integration-test-b"), " integration-images-pull", "", 1) + shard("2", "integration-test-challenges"), ci, "integration-images-pull"},
		"no images job":       {good, strings.Replace(ci, "  integration-images:\n", "  other:\n", 1), "no integration-images job"},
		"shards do not wait":  {good, strings.Replace(ci, "[preflight, integration-images]", "preflight", 1), "integration needs"},
		"images job differs":  {good, strings.Replace(ci, "runs-on: r\n", "runs-on: q\n", 1), "runs-on"},
		"images not handed":   {good, strings.Replace(ci, "          scripts/ci-registry.sh handoff publish a\n", "          true\n", 1), "hands nothing over"},
		"refs not passed":     {good, strings.Replace(ci, ` INTEGRATION_IMAGE_REFS="$INTEGRATION_IMAGE_REFS"`, "", 1), "INTEGRATION_IMAGE_REFS"},
		"shard builds in ci":  {good, ci + "      - run: make integration-images IT_PROJECT=x\n", "builds the images"},
		"no refs output":      {good, strings.Replace(ci, "    outputs:\n      refs: ${{ steps.handoff.outputs.refs }}\n", "", 1), "declares no output"},
		"shard binding gone":  {good, strings.Replace(ci, "          INTEGRATION_IMAGE_REFS: ${{ needs.integration-images.outputs.refs }}\n", "", 1), "does not bind"},
		"literal binding":     {good, strings.Replace(ci, "INTEGRATION_IMAGE_REFS: ${{ needs.integration-images.outputs.refs }}", "INTEGRATION_IMAGE_REFS: a@sha256:0", 1), "binds INTEGRATION_IMAGE_REFS to"},
		"publish no pipefail": {good, strings.Replace(ci, "          set -euo pipefail\n", "", 1), "pipefail"},
		"publish not bash":    {good, strings.Replace(ci, "        shell: bash\n", "", 1), "want bash"},
	} {
		p := integrationShardProblems(tc.mk, []byte(tc.ci))
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}

// pushContext is the expression context of a push to main: no pull request,
// so every github.event.pull_request.* reference is null.
var pushContext = map[string]any{
	"github.event_name":               "push",
	"github.server_url":               "https://github.com",
	"github.repository":               "owner/repo",
	"github.ref":                      "refs/heads/main",
	"needs.preflight.outputs.verdict": "run",
	// v1.85/v1.86: jobs gate on the !cancelled() hand-over prefix with a
	// result term per need; a push run that reaches a job had its needs
	// succeed.
	"needs.preflight.result":          "success",
	"needs.integration-images.result": "success",
}

// withContext returns ctx plus the extra entries.
func withContext(ctx map[string]any, extra map[string]any) map[string]any {
	out := make(map[string]any, len(ctx)+len(extra))
	for k, v := range ctx {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

var exprToken = regexp.MustCompile(`\s*(&&|\|\||==|!=|!|\(|\)|,|'(?:[^']|'')*'|[A-Za-z_][A-Za-z0-9_.*-]*)`)

// condParser evaluates the subset of the Actions expression language the
// workflow's if: conditions use: || && ! == != (), string literals, context
// references (null when absent from the context) and a few functions.
type condParser struct {
	toks []string
	pos  int
	ctx  map[string]any
}

// evalCondition reports whether an if: condition holds in ctx. An empty
// condition holds (the implicit success()).
func evalCondition(cond string, ctx map[string]any) (bool, error) {
	if strings.TrimSpace(cond) == "" {
		return true, nil
	}
	v, err := evalExpr(cond, ctx)
	if err != nil {
		return false, err
	}
	return shardExprTruthy(v), nil
}

// evalExpr returns the value of an expression, with or without its ${{ }}.
func evalExpr(expr string, ctx map[string]any) (any, error) {
	s := strings.TrimSpace(expr)
	if strings.HasPrefix(s, "${{") && strings.HasSuffix(s, "}}") {
		s = strings.TrimSpace(s[3 : len(s)-2])
	}
	var toks []string
	for rest := s; strings.TrimSpace(rest) != ""; {
		m := exprToken.FindStringSubmatchIndex(rest)
		if m == nil || m[0] != 0 {
			return nil, fmt.Errorf("cannot tokenize %q at %q", s, rest)
		}
		toks = append(toks, rest[m[2]:m[3]])
		rest = rest[m[1]:]
	}
	p := &condParser{toks: toks, ctx: ctx}
	v, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("trailing tokens in %q: %q", s, p.toks[p.pos:])
	}
	return v, nil
}

func shardExprTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	default:
		return true
	}
}

func (p *condParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *condParser) expect(tok string) error {
	if p.peek() != tok {
		return fmt.Errorf("want %q at token %d, got %q", tok, p.pos, p.peek())
	}
	p.pos++
	return nil
}

func (p *condParser) or() (any, error) {
	v, err := p.and()
	for err == nil && p.peek() == "||" {
		p.pos++
		var r any
		if r, err = p.and(); err == nil && !shardExprTruthy(v) {
			v = r
		}
	}
	return v, err
}

func (p *condParser) and() (any, error) {
	v, err := p.unary()
	for err == nil && p.peek() == "&&" {
		p.pos++
		var r any
		if r, err = p.unary(); err == nil && shardExprTruthy(v) {
			v = r
		}
	}
	return v, err
}

func (p *condParser) unary() (any, error) {
	if p.peek() == "!" {
		p.pos++
		v, err := p.unary()
		return !shardExprTruthy(v), err
	}
	l, err := p.primary()
	if err != nil {
		return nil, err
	}
	if op := p.peek(); op == "==" || op == "!=" {
		p.pos++
		r, err := p.primary()
		if err != nil {
			return nil, err
		}
		eq := exprEqual(l, r)
		return eq == (op == "=="), nil
	}
	return l, nil
}

func exprEqual(a, b any) bool {
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return strings.EqualFold(as, bs)
	}
	return a == nil && b == nil || a == b
}

func (p *condParser) primary() (any, error) {
	tok := p.peek()
	p.pos++
	switch {
	case tok == "(":
		v, err := p.or()
		if err != nil {
			return nil, err
		}
		return v, p.expect(")")
	case strings.HasPrefix(tok, "'"):
		return strings.ReplaceAll(tok[1:len(tok)-1], "''", "'"), nil
	case tok == "true", tok == "false":
		return tok == "true", nil
	case tok == "null":
		return nil, nil
	case tok == "" || !regexp.MustCompile(`^[A-Za-z_]`).MatchString(tok):
		return nil, fmt.Errorf("unexpected token %q", tok)
	case p.peek() == "(":
		p.pos++
		var args []any
		for p.peek() != ")" {
			a, err := p.or()
			if err != nil {
				return nil, err
			}
			args = append(args, a)
			if p.peek() == "," {
				p.pos++
			}
		}
		p.pos++
		return callExprFunc(tok, args)
	default:
		return p.ctx[tok], nil
	}
}

func callExprFunc(name string, args []any) (any, error) {
	switch name {
	case "success", "always":
		return true, nil
	case "failure", "cancelled":
		return false, nil
	case "fromJSON":
		if len(args) != 1 {
			return nil, fmt.Errorf("fromJSON takes one argument")
		}
		return args[0], nil
	case "startsWith":
		if len(args) != 2 {
			return nil, fmt.Errorf("startsWith takes two arguments")
		}
		s, _ := args[0].(string)
		prefix, _ := args[1].(string)
		return strings.HasPrefix(strings.ToLower(s), strings.ToLower(prefix)), nil
	case "contains":
		if len(args) != 2 {
			return nil, fmt.Errorf("contains takes two arguments")
		}
		want, _ := args[1].(string)
		switch hay := args[0].(type) {
		case string:
			return strings.Contains(strings.ToLower(hay), strings.ToLower(want)), nil
		case []string:
			return slices.ContainsFunc(hay, func(s string) bool { return strings.EqualFold(s, want) }), nil
		default:
			return false, nil
		}
	}
	return nil, fmt.Errorf("unknown function %s", name)
}

// imageHandoffPushProblems lists why a push to main would not build the
// integration images once and hand them to every shard.
func imageHandoffPushProblems(wf shardWorkflow) []string {
	var problems []string
	holds := func(what, cond string, ctx map[string]any) {
		ok, err := evalCondition(cond, ctx)
		switch {
		case err != nil:
			problems = append(problems, fmt.Sprintf("ci.yml: %s if %q: %v", what, cond, err))
		case !ok:
			problems = append(problems, fmt.Sprintf("ci.yml: %s if %q is false on a push to main", what, cond))
		}
	}
	img, ok := wf.Jobs[imagesJob]
	if !ok {
		return []string{"ci.yml: no " + imagesJob + " job"}
	}
	holds(imagesJob, img.If, pushContext)
	publishes := false
	for _, s := range img.Steps {
		if handsImagesOver(s.Run) {
			publishes = true
			holds(imagesJob+" publish step", s.If, pushContext)
		}
	}
	if !publishes {
		problems = append(problems, "ci.yml: "+imagesJob+" job hands nothing over on a push")
	}
	refsRef := "needs." + imagesJob + ".outputs.refs"
	shardCtx := withContext(pushContext, map[string]any{refsRef: "img@sha256:0"})
	shards := 0
	names := make([]string, 0, len(wf.Jobs))
	for name := range wf.Jobs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		j := wf.Jobs[name]
		var pull = -1
		for i, s := range j.Steps {
			if isShardStep(s.Run) {
				pull = i
			}
		}
		if pull < 0 {
			continue
		}
		shards++
		if !slices.Contains([]string(j.Needs), imagesJob) {
			problems = append(problems, fmt.Sprintf("ci.yml: shard job %s does not need %s", name, imagesJob))
		}
		holds("shard job "+name, j.If, pushContext)
		s := j.Steps[pull]
		if !strings.Contains(s.Env["INTEGRATION_IMAGE_REFS"], refsRef) {
			problems = append(problems, fmt.Sprintf("ci.yml: shard job %s does not read %s", name, refsRef))
		}
		holds("shard job "+name+" pull step", s.If, shardCtx)
	}
	if shards == 0 {
		problems = append(problems, "ci.yml: no shard job runs the integration group step (make "+strings.Join(shardTestSetup, " ")+" $SUITES)")
	}
	return problems
}

func readShardWorkflow(t *testing.T) shardWorkflow {
	t.Helper()
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf shardWorkflow
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		t.Fatal(err)
	}
	return wf
}

// TestIntegrationImagesHandoffHoldsOnPush evaluates the job and step
// conditions for a push to main: the images are built once, published, and
// every shard waits for them and pulls the handed refs.
func TestIntegrationImagesHandoffHoldsOnPush(t *testing.T) {
	if p := imageHandoffPushProblems(readShardWorkflow(t)); len(p) != 0 {
		t.Fatalf("push to main: %q", p)
	}
}

func TestIntegrationImagesHandoffOnPush_CatchEachMismatch(t *testing.T) {
	wf := readShardWorkflow(t)
	img := wf.Jobs[imagesJob]
	// The evaluator is not trivially true: a draft PR does not build images.
	draft := map[string]any{
		"github.event_name":                       "pull_request",
		"github.event.pull_request.draft":         true,
		"github.event.pull_request.labels.*.name": []string{"ci:full"},
		"needs.preflight.outputs.verdict":         "run",
		"needs.preflight.result":                  "success", // v1.85 hand-over prefix
	}
	if ok, err := evalCondition(img.If, draft); err != nil || ok {
		t.Errorf("%s if on a draft ci:full PR = %v, %v; want false", imagesJob, ok, err)
	}
	if ok, err := evalCondition(img.If, withContext(draft, map[string]any{"github.event.pull_request.draft": false})); err != nil || !ok {
		t.Errorf("%s if on a ready ci:full PR = %v, %v; want true", imagesJob, ok, err)
	}
	shardName := ""
	for name, j := range wf.Jobs {
		for _, s := range j.Steps {
			if isShardStep(s.Run) {
				shardName = name
			}
		}
	}
	if shardName == "" {
		t.Fatal("no job runs the integration group step (make " + strings.Join(shardTestSetup, " ") + " $SUITES)")
	}
	clone := func() shardWorkflow {
		c := shardWorkflow{Jobs: maps.Clone(wf.Jobs)}
		for name, j := range c.Jobs {
			j.Steps = slices.Clone(j.Steps)
			c.Jobs[name] = j
		}
		return c
	}
	prOnly := "${{ github.event_name == 'pull_request' && needs.preflight.outputs.verdict == 'run' }}"
	for name, tc := range map[string]struct {
		mutate func(shardWorkflow)
		want   string
	}{
		"images job pull_request only": {func(c shardWorkflow) {
			j := c.Jobs[imagesJob]
			j.If = prOnly
			c.Jobs[imagesJob] = j
		}, imagesJob + " if"},
		"publish step pull_request only": {func(c shardWorkflow) {
			j := c.Jobs[imagesJob]
			for i := range j.Steps {
				if handsImagesOver(j.Steps[i].Run) {
					j.Steps[i].If = "${{ github.event_name == 'pull_request' }}"
				}
			}
		}, "publish step"},
		"shard job pull_request only": {func(c shardWorkflow) {
			j := c.Jobs[shardName]
			j.If = prOnly
			c.Jobs[shardName] = j
		}, "shard job " + shardName + " if"},
		"shard does not wait": {func(c shardWorkflow) {
			j := c.Jobs[shardName]
			j.Needs = needsList{"preflight"}
			c.Jobs[shardName] = j
		}, "does not need"},
		"pull step skips on refs": {func(c shardWorkflow) {
			j := c.Jobs[shardName]
			for i := range j.Steps {
				if isShardStep(j.Steps[i].Run) {
					j.Steps[i].If = "${{ needs.integration-images.outputs.refs == '' }}"
				}
			}
		}, "pull step"},
		"refs not read": {func(c shardWorkflow) {
			j := c.Jobs[shardName]
			for i := range j.Steps {
				if isShardStep(j.Steps[i].Run) {
					j.Steps[i].Env = map[string]string{}
				}
			}
		}, "does not read"},
	} {
		c := clone()
		tc.mutate(c)
		p := imageHandoffPushProblems(c)
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}

// A compose-backed suite target starts its stack with `<project> run`. Two
// runs in one shard, in one suite's recipe or in two suites', that share a
// compose project with no full `down -v` of it between them reuse the first
// run's containers: the second `run` finds the first stack's swtpm still up
// and unhealthy, and fails before its tests start (#2961). These events are
// what composeSuiteProblems reads from a recipe, in order.
type composeEvent struct {
	pos     int
	project string
	down    bool // `down -v`; otherwise a `run`
}

var (
	composeTrap    = regexp.MustCompile(`trap '[^']*'`)
	composeCallUse = regexp.MustCompile(`\$\(call compose,([A-Za-z0-9_-]+)\)[ \t]+(run|down -v)\b`)
	composeVarUse  = regexp.MustCompile(`\$\(([A-Za-z0-9_]+)\)[ \t]+(run|down -v)\b`)
	composeCallDef = regexp.MustCompile(`\$\(call compose,([A-Za-z0-9_-]+)\)`)
	composeDefCall = regexp.MustCompile(`\$\(call ([A-Za-z0-9_]+)\)`)
)

// composeEvents returns the compose runs and full teardowns recipe performs,
// in order. A trap's body runs at exit, not where it stands, so it is dropped;
// a $(call <define>) is read in place.
func composeEvents(mk, target, recipe string) []composeEvent {
	recipe = composeTrap.ReplaceAllString(recipe, "")
	recipe = composeDefCall.ReplaceAllStringFunc(recipe, func(m string) string {
		if body, ok := makeDefine(mk, composeDefCall.FindStringSubmatch(m)[1]); ok {
			return composeTrap.ReplaceAllString(body, "")
		}
		return m
	})
	var out []composeEvent
	for _, m := range composeCallUse.FindAllStringSubmatchIndex(recipe, -1) {
		out = append(out, composeEvent{pos: m[0], project: recipe[m[2]:m[3]], down: recipe[m[4]:m[5]] != "run"})
	}
	for _, m := range composeVarUse.FindAllStringSubmatchIndex(recipe, -1) {
		name := recipe[m[2]:m[3]]
		def, ok := makeDefs(mk)[target][name]
		if !ok {
			def = makeDefs(mk)[""][name]
		}
		p := composeCallDef.FindStringSubmatch(def)
		if p == nil {
			continue
		}
		out = append(out, composeEvent{pos: m[0], project: p[1], down: recipe[m[4]:m[5]] != "run"})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].pos < out[j].pos })
	return out
}

// composeSuiteProblems reports each compose run in a shard that would start
// on a project an earlier run in the same shard left up.
func composeSuiteProblems(mk string, shards []string) []string {
	var problems []string
	for _, shard := range shards {
		suites, ok := integrationSuites(mk, "integration-test-shard-"+shard)
		if !ok {
			problems = append(problems, fmt.Sprintf("integration-test-shard-%s: no such target", shard))
			continue
		}
		up := map[string]string{} // project -> suite whose run left it up
		for _, suite := range suites {
			recipe, ok := makeRecipe(mk, suite)
			if !ok {
				continue
			}
			for _, e := range composeEvents(mk, suite, recipe) {
				if e.down {
					delete(up, e.project)
					continue
				}
				if prev, ok := up[e.project]; ok {
					problems = append(problems, fmt.Sprintf("shard %s: %s starts compose project %q that %s left up; give it its own project or `down -v` it first", shard, suite, e.project, prev))
				}
				up[e.project] = suite
			}
		}
	}
	return problems
}

func TestIntegrationShardSuitesStartOwnComposeProject(t *testing.T) {
	for _, p := range composeSuiteProblems(readMakefile(t), wantShards) {
		t.Error(p)
	}
}

// makeEdges are the prerequisites of one target in make's own database.
type makeEdges struct{ needs, orderOnly []string }

var makeDatabaseRule = regexp.MustCompile(`(?m)^([A-Za-z0-9][A-Za-z0-9_.-]*):((?:[ \t]+[A-Za-z0-9_.|/-]+)*)[ \t]*$`)

// makeDatabase reads the rules `make -p` prints.
func makeDatabase(out string) map[string]makeEdges {
	db := map[string]makeEdges{}
	for _, m := range makeDatabaseRule.FindAllStringSubmatch(out, -1) {
		needs, orderOnly, _ := strings.Cut(m[2], "|")
		db[m[1]] = makeEdges{strings.Fields(needs), strings.Fields(orderOnly)}
	}
	return db
}

// before returns every target make finishes before it starts target.
func before(db map[string]makeEdges, target string) map[string]bool {
	done := map[string]bool{}
	var walk func(t string)
	walk = func(t string) {
		for _, p := range slices.Concat(db[t].needs, db[t].orderOnly) {
			if !done[p] {
				done[p] = true
				walk(p)
			}
		}
	}
	walk(target)
	return done
}

// startOrderProblems reports each target of goal that make -j may start before
// the cleanup is done or before images is, and each that waits for a suite it
// does not need. The cleanup takes down the stack of a running suite.
func startOrderProblems(db map[string]makeEdges, goal, images string) []string {
	const cleanup = "clean-test-containers"
	all := before(db, goal)
	var problems []string
	for _, t := range append([]string{cleanup, images}, db[goal].needs...) {
		if !all[t] {
			problems = append(problems, fmt.Sprintf("%s: does not run %s", goal, t))
		}
	}
	for _, t := range slices.Sorted(maps.Keys(all)) {
		if t == cleanup {
			continue
		}
		first := before(db, t)
		if !first[cleanup] {
			problems = append(problems, fmt.Sprintf("%s: %s may start before %s is done", goal, t, cleanup))
		}
		if t != images && !first[images] {
			problems = append(problems, fmt.Sprintf("%s: %s may start before %s is done", goal, t, images))
		}
		for _, p := range db[t].orderOnly {
			if p != cleanup && p != images {
				problems = append(problems, fmt.Sprintf("%s: %s waits for %s", goal, t, p))
			}
		}
	}
	return problems
}

// readMakeDatabase returns the rules make has when it is asked for goal. It
// runs no recipe: -q stops at the first target that is out of date.
func readMakeDatabase(t *testing.T, goal string) map[string]makeEdges {
	t.Helper()
	env := append(os.Environ(), "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=")
	out, err := runMakeReal(t, env, "-p", "-q", goal)
	db := makeDatabase(out)
	if _, ok := db[goal]; !ok {
		t.Fatalf("make -pq %s printed no rule for it: %v", goal, err)
	}
	return db
}

func TestIntegrationSuitesStartAfterTheCleanup(t *testing.T) {
	goals := map[string]string{"integration-test": "integration-images"}
	for _, n := range wantShards {
		goals["integration-test-shard-"+n] = "integration-images-pull"
	}
	for goal, images := range goals {
		t.Run(goal, func(t *testing.T) {
			t.Parallel()
			for _, p := range startOrderProblems(readMakeDatabase(t, goal), goal, images) {
				t.Error(p)
			}
		})
	}
	// A suite asked for alone neither cleans up nor waits for the images.
	t.Run("suite alone", func(t *testing.T) {
		t.Parallel()
		db := readMakeDatabase(t, "integration-test-cli")
		full := before(db, "integration-test")
		if !full["integration-test-storage-file"] {
			t.Fatalf("integration-test runs %q, want integration-test-storage-file among them", slices.Sorted(maps.Keys(full)))
		}
		for suite := range full {
			if first := before(db, suite); first["clean-test-containers"] || first["integration-images"] || first["integration-images-pull"] {
				t.Errorf("%s alone runs %q first", suite, slices.Sorted(maps.Keys(first)))
			}
		}
	})
}

func TestStartOrderProblems_CanFail(t *testing.T) {
	const goal = "g: clean-test-containers images a b\n"
	for name, c := range map[string]struct {
		rules string
		want  []string
	}{
		"ordered": {"images: | clean-test-containers\na: c | images\nb: | clean-test-containers images\nc: | images\n", nil},
		"siblings": {"images:\na:\nb: | clean-test-containers images\n", []string{
			"g: a may start before clean-test-containers is done", "g: a may start before images is done",
			"g: images may start before clean-test-containers is done"}},
		"part of a suite": {"images: | clean-test-containers\na: c | images\nb: | images\nc:\n", []string{
			"g: c may start before clean-test-containers is done", "g: c may start before images is done"}},
		"suites in a row": {"images: | clean-test-containers\na: | images\nb: | images a\n", []string{"g: b waits for a"}},
	} {
		if got := startOrderProblems(makeDatabase(goal+"clean-test-containers:\n"+c.rules), "g", "images"); !slices.Equal(got, c.want) {
			t.Errorf("%s: problems %q, want %q", name, got, c.want)
		}
	}
	if got := startOrderProblems(makeDatabase("g: a\na:\n"), "g", "images"); !slices.Contains(got, "g: does not run clean-test-containers") {
		t.Errorf("no cleanup: problems %q", got)
	}
}

// sharedProject is the one compose project suites may share: they exec in its
// running devcontainer, and none of them takes it down.
const sharedProject = "devcontainer"

var (
	composeSubcommand = regexp.MustCompile(`\$\((?:call compose,([A-Za-z0-9_-]+)|([A-Za-z0-9_]+))\)[ \t]+(?:[^;&|\n]*?[ \t])?(up|exec|run|build|ps|logs|cp|down|stop|rm|kill)\b([^;&|\n]*)`)
	composeService    = regexp.MustCompile(`^[a-z][a-z0-9_-]*$`)
	dockerRemove      = regexp.MustCompile(`\bdocker[ \t]+(?:container[ \t]+)?(?:rm|stop|kill)\b[^;&|\n]*-` + sharedProject + `\b`)
	subMakeLine       = regexp.MustCompile(`\$\(MAKE\)([^;&|\n]*)`)
)

// stopsSharedProject returns the command by which target takes down, stops or
// removes the shared devcontainer, "" for none: in its recipe, in what the
// recipe uses, or in a target it needs or makes; known keeps the answers. A suite it needs answers for
// itself. Stopping another service of the project by name leaves the
// devcontainer up.
func stopsSharedProject(mk, target string, known map[string]string) (by string) {
	if by, ok := known[target]; ok {
		return by
	}
	known[target] = ""
	defer func() { known[target] = by }()
	text := strings.ReplaceAll(recipeText(mk, target), "\\\n", " ")
	defs := makeDefs(mk)
	var shared func(name string, depth int) bool
	shared = func(name string, depth int) bool {
		def, ok := defs[target][name]
		if !ok {
			def = defs[""][name]
		}
		if m := composeCallDef.FindStringSubmatch(def); m != nil {
			return m[1] == sharedProject
		}
		return depth < 8 && slices.ContainsFunc(makeVarUse.FindAllStringSubmatch(def, -1), func(m []string) bool { return shared(m[1], depth+1) })
	}
	for _, m := range composeSubcommand.FindAllStringSubmatch(text, -1) {
		if m[1] != sharedProject && (m[2] == "" || !shared(m[2], 0)) {
			continue
		}
		services := slices.DeleteFunc(strings.Fields(m[4]), func(w string) bool { return !composeService.MatchString(w) })
		switch m[3] {
		case "down":
			return strings.TrimSpace(m[0])
		case "stop", "rm", "kill":
			if len(services) == 0 || slices.Contains(services, sharedProject) {
				return strings.TrimSpace(m[0])
			}
		}
	}
	if m := dockerRemove.FindString(text); m != "" {
		return m
	}
	next, _ := makePrerequisites(mk, target)
	next = slices.DeleteFunc(next, func(p string) bool { return strings.HasPrefix(p, "integration-test-") })
	for _, m := range subMakeLine.FindAllStringSubmatch(text, -1) {
		next = append(next, strings.Fields(m[1])...)
	}
	for _, t := range next {
		if by := stopsSharedProject(mk, t, known); by != "" {
			return by
		}
	}
	return ""
}

// parallelProjectProblems reports each compose project that two suites of
// aggregate use. make -j runs them side by side, and one takes the other's
// stack down. A suite counts with the suites it has as prerequisites: this
// compares one suite of aggregate with another, not the parts of one. The
// shared devcontainer is exempt as long as no suite stops it: one that does is
// reported.
func parallelProjectProblems(mk, aggregate string) []string {
	after := map[string]map[string]bool{} // suite -> the suites make runs before it
	var walk func(s string) map[string]bool
	walk = func(s string) map[string]bool {
		if before, ok := after[s]; ok {
			return before
		}
		before := map[string]bool{}
		after[s] = before
		sub, _ := integrationSuites(mk, s)
		for _, x := range sub {
			before[x] = true
			maps.Copy(before, walk(x))
		}
		return before
	}
	suites := slices.Sorted(maps.Keys(walk(aggregate)))
	top, _ := integrationSuites(mk, aggregate)
	oneSuite := func(a, b string) bool {
		return slices.ContainsFunc(top, func(s string) bool {
			return (s == a || after[s][a]) && (s == b || after[s][b])
		})
	}
	users := map[string][]string{}
	var problems []string
	stops := map[string]string{}
	for _, suite := range suites {
		if by := stopsSharedProject(mk, suite, stops); by != "" {
			problems = append(problems, fmt.Sprintf("%s: %s stops the shared devcontainer other suites run in: %s", aggregate, suite, by))
		}
		projects := map[string]bool{}
		for _, m := range composeCallDef.FindAllStringSubmatch(recipeText(mk, suite), -1) {
			projects[m[1]] = true
		}
		for _, p := range slices.Sorted(maps.Keys(projects)) {
			for _, other := range users[p] {
				if p != sharedProject && !oneSuite(suite, other) {
					problems = append(problems, fmt.Sprintf("%s: %s and %s share compose project %q; give one its own", aggregate, other, suite, p))
				}
			}
			users[p] = append(users[p], suite)
		}
	}
	return problems
}

func TestIntegrationSuitesShareNoComposeProject(t *testing.T) {
	for _, p := range parallelProjectProblems(readMakefile(t), "integration-test") {
		t.Error(p)
	}
}

func TestParallelProjectProblems_CanFail(t *testing.T) {
	const mk = "API_COMPOSE := cd x && $(call compose,api)\n" +
		"DEV := $(call compose,devcontainer)\n" +
		"TEARDOWN = $(API_COMPOSE) down -v\n" +
		"define kill_api\n\t@$(API_COMPOSE) down -v || true\nendef\n" +
		"integration-test: integration-test-a integration-test-b\n" +
		"integration-test-a:\n\t$(call kill_api)\n\t@trap '$(TEARDOWN)' EXIT; $(API_COMPOSE) run --rm t\n"
	const shared = `integration-test: integration-test-a and integration-test-b share compose project "api"; give one its own`
	const stops = "integration-test: integration-test-b stops the shared devcontainer other suites run in: "
	for name, c := range map[string]struct {
		rules string
		want  []string
	}{
		"same variable":                         {"integration-test-b:\n\t@$(API_COMPOSE) run --rm t\n", []string{shared}},
		"teardown alone":                        {"integration-test-b:\n\t@trap '$(TEARDOWN)' EXIT; $(call compose,b) run --rm t\n", []string{shared}},
		"define alone":                          {"integration-test-b:\n\t$(call kill_api)\n\t@$(call compose,b) run --rm t\n", []string{shared}},
		"nested suite":                          {"integration-test-b: integration-test-c\nintegration-test-c:\n\t@$(API_COMPOSE) run --rm t\n", []string{strings.ReplaceAll(shared, "test-b", "test-c")}},
		"own project":                           {"integration-test-b: API_COMPOSE := cd x && $(call compose,b)\nintegration-test-b:\n\t$(call kill_api)\n\t@trap '$(TEARDOWN)' EXIT; $(API_COMPOSE) run --rm t\n", nil},
		"parts of one suite":                    {"integration-test-a: integration-test-c\nintegration-test-c:\n\t@$(API_COMPOSE) run --rm t\nintegration-test-b:\n\t@$(call compose,b) run --rm t\n", nil},
		"runs after the other":                  {"integration-test-b: integration-test-a\n\t@$(API_COMPOSE) run --rm t\n", nil},
		"devcontainer":                          {"integration-test-a:\nintegration-test-b:\n\t@$(DEV) exec t\n", nil},
		"devcontainer, another service stopped": {"integration-test-b:\n\t@$(DEV) up -d t || $(DEV) stop t >/dev/null 2>&1 || true\n", nil},
		"devcontainer down":                     {"integration-test-b:\n\t@$(DEV) down >/dev/null 2>&1 || true\n", []string{stops + "$(DEV) down >/dev/null 2>"}},
		"devcontainer stopped":                  {"integration-test-b:\n\t@$(call compose,devcontainer) --profile p stop -t 1\n", []string{stops + "$(call compose,devcontainer) --profile p stop -t 1"}},
		"devcontainer removed by name":          {"integration-test-b:\n\t@$(DEV) \\\n\t\trm -sf t devcontainer; true\n", []string{stops + "$(DEV)  \t\trm -sf t devcontainer"}},
		"devcontainer removed by docker":        {"integration-test-b:\n\t@docker rm -f $(COMPOSE_NS)-devcontainer-1\n", []string{stops + "docker rm -f $(COMPOSE_NS)-devcontainer"}},
		"devcontainer down in a trap variable":  {"DOWN = $(MORE) down -v\nMORE = $(DEV) -f x\nintegration-test-b:\n\t@trap '$(DOWN)' EXIT; true\n", []string{stops + "$(MORE) down -v"}},
		"devcontainer down in a sub-make":       {"dev-down:\n\t@$(DEV) down\nintegration-test-b:\n\t@$(MAKE) --no-print-directory dev-down\n", []string{stops + "$(DEV) down"}},
		"devcontainer down in a prerequisite":   {"dev-down:\n\t@$(DEV) down\nintegration-test-b: dev-down\n", []string{stops + "$(DEV) down"}},
	} {
		if got := parallelProjectProblems(mk+c.rules, "integration-test"); !slices.Equal(got, c.want) {
			t.Errorf("%s: problems %q, want %q", name, got, c.want)
		}
	}
}

// TestCleanTestContainersFailsOnTheRemoteSDKProject holds that the target
// fails, and prints what docker said, when the project of
// integration-test-sdk-go-remote cannot be removed: that project has no compose
// file directory of its own, so the cleanup script never reaches it.
func TestCleanTestContainersFailsOnTheRemoteSDKProject(t *testing.T) {
	const said = "cannot remove the remote SDK stack"
	for _, tt := range []struct {
		name, exit string
		fails      bool
	}{
		{"removed", "0", false},
		{"not removed", "1", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			env, log := harnessFakeDockerPS(t, "true ;; compose) case \"$*\" in *-sdk-go-remote\\ down\\ -v*) echo '"+said+"' >&2; exit "+tt.exit+" ;; esac")
			out, err := runMakeReal(t, env, "clean-test-containers", "IT_PROJECT="+harnessCleanupProject, "BUILD_DIR="+t.TempDir())
			calls, readErr := os.ReadFile(log)
			if readErr != nil {
				t.Fatal(readErr)
			}
			if !strings.Contains(string(calls), "-p "+harnessCleanupProject+"-sdk-go-remote down -v") {
				t.Fatalf("the remote SDK project was not taken down:\n%s", calls)
			}
			if (err != nil) != tt.fails {
				t.Errorf("clean-test-containers error = %v, want one: %v\n%s", err, tt.fails, out)
			}
			if strings.Contains(out, said) != tt.fails {
				t.Errorf("docker's own message printed = %v, want %v:\n%s", !tt.fails, tt.fails, out)
			}
		})
	}
}

func TestComposeSuiteProblems_CanFail(t *testing.T) {
	mk := "API_COMPOSE := cd x && $(call compose,api)\n" +
		"SSH_COMPOSE := cd x && $(call compose,api-ssh)\n" +
		"define kill_api\n\t@$(API_COMPOSE) down -v --remove-orphans || true\nendef\n" +
		"integration-test-shard-1: clean-test-containers integration-test-a integration-test-b\n"
	cases := map[string]struct {
		rules string
		want  int
	}{
		"one project, two runs": {"integration-test-a:\n\t@trap '$(API_COMPOSE) down -v' EXIT; $(API_COMPOSE) run --rm t && $(API_COMPOSE) run --rm t\n", 1},
		"down -v between":       {"integration-test-a:\n\t@$(API_COMPOSE) run --rm t && $(API_COMPOSE) down -v && $(API_COMPOSE) run --rm t\n", 0},
		"own project":           {"integration-test-a:\n\t@$(API_COMPOSE) run --rm t && $(API_COMPOSE) down -v && $(SSH_COMPOSE) run --rm t\n", 0},
		"two suites, no down":   {"integration-test-a:\n\t@$(API_COMPOSE) run --rm t\nintegration-test-b:\n\t@$(call compose,api) run --rm t\n", 1},
		"two suites, define":    {"integration-test-a:\n\t@$(API_COMPOSE) run --rm t\nintegration-test-b:\n\t$(call kill_api)\n\t@$(API_COMPOSE) run --rm t\n", 0},
	}
	for name, c := range cases {
		if got := len(composeSuiteProblems(mk+c.rules, []string{"1"})); got != c.want {
			t.Errorf("%s: %d problems, want %d", name, got, c.want)
		}
	}
}
