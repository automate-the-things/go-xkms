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
// that are not suites.
var shardTestSetup = []string{"clean-test-containers", "integration-images"}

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
		Env   map[string]string `yaml:"env"`
		Steps []struct {
			Env map[string]string `yaml:"env"`
			Run string            `yaml:"run"`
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
	// v1.80: the integration job is a matrix of groups (shard + suites),
	// not the Makefile's shard targets. Every suite a group names must be a
	// Makefile target, and every suite of integration-test must be run by
	// some group, directly or through all of its own integration-test-*
	// suites (integration-test-api-all split over two groups).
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
	runs := false
	for _, s := range job.Steps {
		if s.Env["SUITES"] == "${{ matrix.suites }}" && strings.Contains(s.Run, "make "+strings.Join(shardTestSetup, " ")+" $SUITES ") {
			runs = true
		}
		if strings.Contains(s.Run, "make integration-test ") {
			problems = append(problems, "ci.yml: integration job runs the full make integration-test")
		}
	}
	if !runs {
		problems = append(problems, "ci.yml: integration job has no make "+strings.Join(shardTestSetup, " ")+" $SUITES step with SUITES: ${{ matrix.suites }}")
	}
	return problems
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
}

func TestIntegrationShardProblems_CanFail(t *testing.T) {
	const full = "integration-test: clean-test-containers integration-images integration-test-a integration-test-challenges integration-test-b\n" +
		"integration-test: SUITE_BUILD :=\n" +
		"integration-test-a:\nintegration-test-b:\nintegration-test-challenges:\n"
	// splitB defines integration-test-b as two suites; it goes before full,
	// whose empty integration-test-b rule would otherwise be read first.
	const splitB = "integration-test-b: integration-test-b1 integration-test-b2\nintegration-test-b1:\nintegration-test-b2:\n"
	shard := func(n, suites string) string {
		return "integration-test-shard-" + n + ": clean-test-containers integration-images " + suites + "\n" +
			"integration-test-shard-" + n + ": SUITE_BUILD :=\n"
	}
	const ci = "jobs:\n  integration:\n    strategy:\n      fail-fast: false\n      matrix:\n        include:\n" +
		"          - shard: 1\n            suites: integration-test-a integration-test-b\n" +
		"          - shard: 2\n            suites: integration-test-challenges\n" +
		"    env:\n      IT_PROJECT: p-${{ matrix.shard }}\n" +
		"    steps:\n      - env:\n          SUITES: ${{ matrix.suites }}\n" +
		"        run: make clean-test-containers integration-images $SUITES IT_PROJECT=x\n"
	good := full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges")
	if p := integrationShardProblems(good, []byte(ci)); len(p) != 0 {
		t.Fatalf("good layout: %q", p)
	}
	// A suite split over groups is covered when each of its suites is.
	split := splitB + full +
		shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges")
	splitCI := strings.Replace(ci, "suites: integration-test-a integration-test-b\n", "suites: integration-test-a integration-test-b1\n          - shard: 3\n            suites: integration-test-b2\n", 1)
	if p := integrationShardProblems(split, []byte(splitCI)); len(p) != 0 {
		t.Fatalf("split layout: %q", p)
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
		"full suite in ci":           {good, strings.Replace(ci, "make clean-test-containers integration-images $SUITES ", "make integration-test ", 1), "runs the full make integration-test"},
		"step not on the group":      {good, strings.Replace(ci, "${{ matrix.suites }}", "integration-test-a", 1), "no make clean-test-containers integration-images $SUITES step"},
		"shared project":             {good, strings.Replace(ci, "p-${{ matrix.shard }}", "p", 1), "IT_PROJECT"},
		"shard lacks vars":           {full + "integration-test-shard-1: clean-test-containers integration-images integration-test-a integration-test-b\n" + shard("2", "integration-test-challenges"), ci, "target-specific"},
	} {
		p := integrationShardProblems(tc.mk, []byte(tc.ci))
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}
