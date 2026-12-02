package buildgates

import (
	"fmt"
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

// wantShards is the integration matrix, balanced by measured suite time (#2525).
var wantShards = []string{"1", "2", "3", "4", "5", "6", "7", "8"}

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
				Shard []any `yaml:"shard"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Needs   needsList         `yaml:"needs"`
		If      string            `yaml:"if"`
		RunsOn  any               `yaml:"runs-on"`
		Env     map[string]string `yaml:"env"`
		Outputs map[string]string `yaml:"outputs"`
		Steps   []struct {
			ID    string            `yaml:"id"`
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
	inFull := map[string]bool{}
	for _, s := range full {
		inFull[s] = true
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
		}
		if slices.Contains(suites, "integration-test-challenges") && len(suites) != 1 {
			problems = append(problems, fmt.Sprintf("%s: integration-test-challenges must be alone in its shard, it has %q", target, suites))
		}
		if got := targetSpecificVars(mk, target); !slices.Equal(got, fullVars) {
			problems = append(problems, fmt.Sprintf("%s: target-specific variables %q, integration-test has %q", target, got, fullVars))
		}
	}
	for _, s := range full {
		if _, ok := owner[s]; !ok && len(shards) > 0 {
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
	var matrix []string
	for _, v := range job.Strategy.Matrix.Shard {
		matrix = append(matrix, fmt.Sprint(v))
	}
	a, b := slices.Clone(matrix), slices.Clone(shards)
	sort.Strings(a)
	sort.Strings(b)
	if !slices.Equal(a, b) {
		problems = append(problems, fmt.Sprintf("ci.yml: integration matrix.shard %q, Makefile shards %q", matrix, shards))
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
		if strings.Contains(s.Run, "make integration-test-shard-${{ matrix.shard }} ") {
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
		problems = append(problems, "ci.yml: integration job has no make integration-test-shard-${{ matrix.shard }} step")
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
	if img.If != itIf {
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
		if !strings.Contains(s.Run, "scripts/ci-registry.sh handoff ") {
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
	var wf shardWorkflow
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		t.Fatal(err)
	}
	var matrix []string
	for _, v := range wf.Jobs["integration"].Strategy.Matrix.Shard {
		matrix = append(matrix, fmt.Sprint(v))
	}
	if !slices.Equal(matrix, wantShards) {
		t.Errorf("ci.yml: integration matrix.shard %q, want %q", matrix, wantShards)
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
		"integration-test: SUITE_BUILD :=\n"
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
		"    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2]\n" +
		"    env:\n      IT_PROJECT: p-${{ matrix.shard }}\n" +
		"    steps:\n      - env:\n          INTEGRATION_IMAGE_REFS: ${{ needs.integration-images.outputs.refs }}\n" +
		"        run: make integration-test-shard-${{ matrix.shard }} IT_PROJECT=x INTEGRATION_IMAGE_REFS=\"$INTEGRATION_IMAGE_REFS\"\n"
	good := full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges")
	if p := integrationShardProblems(good, []byte(ci)); len(p) != 0 {
		t.Fatalf("good layout: %q", p)
	}
	for name, tc := range map[string]struct{ mk, ci, want string }{
		"suite in no shard":     {full + shard("1", "integration-test-a") + shard("2", "integration-test-challenges"), ci, "in no shard"},
		"suite in two shards":   {full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges integration-test-b"), ci, "in both"},
		"challenges not alone":  {full + shard("1", "integration-test-a") + shard("2", "integration-test-challenges integration-test-b"), ci, "alone"},
		"suite not in full":     {full + shard("1", "integration-test-a integration-test-b integration-test-c") + shard("2", "integration-test-challenges"), ci, "does not run"},
		"matrix misses a shard": {good, strings.Replace(ci, "[1, 2]", "[1]", 1), "matrix.shard"},
		"full suite in ci":      {good, strings.Replace(ci, "make integration-test-shard-${{ matrix.shard }} ", "make integration-test ", 1), "no make integration-test-shard"},
		"shared project":        {good, strings.Replace(ci, "p-${{ matrix.shard }}", "p", 1), "IT_PROJECT"},
		"shard lacks vars":      {full + "integration-test-shard-1: clean-test-containers integration-images-pull integration-test-a integration-test-b\n" + shard("2", "integration-test-challenges"), ci, "target-specific"},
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
		"shard binding gone":  {good, strings.Replace(ci, "      - env:\n          INTEGRATION_IMAGE_REFS: ${{ needs.integration-images.outputs.refs }}\n        run:", "      - run:", 1), "does not bind"},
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
