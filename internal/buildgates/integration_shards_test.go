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
	integrationShardsVar = regexp.MustCompile(`(?m)^INTEGRATION_SHARDS := (.*)$`)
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
				Shard []any `yaml:"shard"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Env   map[string]string `yaml:"env"`
		Steps []struct {
			Run string `yaml:"run"`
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
	// INTEGRATION_SHARDS names the shards for .PHONY and the recipe; it must
	// list exactly the shard rules (DS-11234).
	if m := integrationShardsVar.FindStringSubmatch(mk); m == nil {
		problems = append(problems, "Makefile: no INTEGRATION_SHARDS := line")
	} else if a, b := strings.Fields(m[1]), slices.Clone(shards); !slices.Equal(a, b) {
		problems = append(problems, fmt.Sprintf("Makefile: INTEGRATION_SHARDS %q, shard rules %q", a, b))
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
	runs := false
	for _, s := range job.Steps {
		if strings.Contains(s.Run, "make integration-test-shard-${{ matrix.shard }} ") {
			runs = true
		}
		if strings.Contains(s.Run, "make integration-test ") {
			problems = append(problems, "ci.yml: integration job runs the full make integration-test")
		}
	}
	if !runs {
		problems = append(problems, "ci.yml: integration job has no make integration-test-shard-${{ matrix.shard }} step")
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
		"INTEGRATION_SHARDS := 1 2\n"
	shard := func(n, suites string) string {
		return "integration-test-shard-" + n + ": clean-test-containers integration-images " + suites + "\n" +
			"integration-test-shard-" + n + ": SUITE_BUILD :=\n"
	}
	const ci = "jobs:\n  integration:\n    strategy:\n      fail-fast: false\n      matrix:\n        shard: [1, 2]\n" +
		"    env:\n      IT_PROJECT: p-${{ matrix.shard }}\n" +
		"    steps:\n      - run: make integration-test-shard-${{ matrix.shard }} IT_PROJECT=x\n"
	good := full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges")
	if p := integrationShardProblems(good, []byte(ci)); len(p) != 0 {
		t.Fatalf("good layout: %q", p)
	}
	for name, tc := range map[string]struct{ mk, ci, want string }{
		"suite in no shard":      {full + shard("1", "integration-test-a") + shard("2", "integration-test-challenges"), ci, "in no shard"},
		"suite in two shards":    {full + shard("1", "integration-test-a integration-test-b") + shard("2", "integration-test-challenges integration-test-b"), ci, "in both"},
		"challenges not alone":   {full + shard("1", "integration-test-a") + shard("2", "integration-test-challenges integration-test-b"), ci, "alone"},
		"suite not in full":      {full + shard("1", "integration-test-a integration-test-b integration-test-c") + shard("2", "integration-test-challenges"), ci, "does not run"},
		"matrix misses a shard":  {good, strings.Replace(ci, "[1, 2]", "[1]", 1), "matrix.shard"},
		"full suite in ci":       {good, strings.Replace(ci, "make integration-test-shard-${{ matrix.shard }} ", "make integration-test ", 1), "no make integration-test-shard"},
		"shared project":         {good, strings.Replace(ci, "p-${{ matrix.shard }}", "p", 1), "IT_PROJECT"},
		"shard list out of sync": {strings.Replace(good, "INTEGRATION_SHARDS := 1 2", "INTEGRATION_SHARDS := 1", 1), ci, "INTEGRATION_SHARDS"},
		"shard lacks vars":       {full + "integration-test-shard-1: clean-test-containers integration-images integration-test-a integration-test-b\n" + shard("2", "integration-test-challenges"), ci, "target-specific"},
	} {
		p := integrationShardProblems(tc.mk, []byte(tc.ci))
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}

// TestIntegrationShardsTimeEachSuite: every suite in a shard is followed by
// its it-elapsed-<suite> marker, so each shard log carries a per-suite
// elapsed line to rebalance the shards from (DS-11234).
func TestIntegrationShardsTimeEachSuite(t *testing.T) {
	mk := readMakefile(t)
	if !strings.Contains(mk, "\nit-elapsed-%:") || !strings.Contains(mk, "\nit-clock:") {
		t.Fatal("Makefile lacks the it-clock and it-elapsed-% rules")
	}
	for _, m := range integrationShardsVar.FindAllStringSubmatch(mk, 1) {
		for _, n := range strings.Fields(m[1]) {
			target := "integration-test-shard-" + n
			prereqs, ok := makePrerequisites(mk, target)
			if !ok || !slices.Contains(prereqs, "it-clock") {
				t.Errorf("%s: no it-clock prerequisite in %q", target, prereqs)
			}
			for i, p := range prereqs {
				if !strings.HasPrefix(p, "integration-test-") {
					continue
				}
				want := "it-elapsed-" + strings.TrimPrefix(p, "integration-test-")
				if i+1 >= len(prereqs) || prereqs[i+1] != want {
					t.Errorf("%s: %s is not followed by %s", target, p, want)
				}
			}
		}
	}
}
