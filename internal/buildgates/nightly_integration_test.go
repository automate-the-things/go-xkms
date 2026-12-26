package buildgates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// bareIntegrationTest matches a `make integration-test` that names no suite:
// the serial all-suites run the nightly job used before DS-11357.
var bareIntegrationTest = regexp.MustCompile(`make integration-test(\s|$)`)

// workflowIntegrationGroups reads a workflow's job matrix as shard -> suites.
func workflowIntegrationGroups(data []byte, job string) (map[string][]string, *bool, []string, error) {
	var wf shardWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return nil, nil, nil, err
	}
	j, ok := wf.Jobs[job]
	if !ok {
		return nil, nil, nil, fmt.Errorf("no job %q", job)
	}
	groups := map[string][]string{}
	for _, inc := range j.Strategy.Matrix.Include {
		groups[fmt.Sprint(inc.Shard)] = strings.Fields(inc.Suites)
	}
	var runs []string
	for _, s := range j.Steps {
		runs = append(runs, s.Run)
	}
	return groups, j.Strategy.FailFast, runs, nil
}

// nightlyIntegrationProblems lists how nightly.yml's integration-test job
// differs from ci.yml's integration matrix (DS-11357).
func nightlyIntegrationProblems(ci, nightly []byte) []string {
	ciGroups, _, _, err := workflowIntegrationGroups(ci, "integration")
	if err != nil {
		return []string{"ci.yml: " + err.Error()}
	}
	nGroups, failFast, runs, err := workflowIntegrationGroups(nightly, "integration-test")
	if err != nil {
		return []string{"nightly.yml: " + err.Error()}
	}
	var problems []string
	if len(ciGroups) == 0 {
		problems = append(problems, "ci.yml's integration job has no matrix groups")
	}
	count := map[string]int{}
	for _, suites := range nGroups {
		for _, s := range suites {
			count[s]++
		}
	}
	ciCount := map[string]int{}
	for shard, suites := range ciGroups {
		for _, s := range suites {
			ciCount[s]++
		}
		if !slices.Equal(suites, nGroups[shard]) {
			problems = append(problems, fmt.Sprintf("nightly.yml group %s runs %v, ci.yml runs %v", shard, nGroups[shard], suites))
		}
	}
	for s, n := range ciCount {
		if count[s] != n {
			problems = append(problems, fmt.Sprintf("suite %s: nightly.yml runs it %d times, ci.yml %d", s, count[s], n))
		}
	}
	for s := range count {
		if ciCount[s] == 0 {
			problems = append(problems, fmt.Sprintf("suite %s is in nightly.yml but not in ci.yml's integration matrix", s))
		}
	}
	if len(nGroups) > 0 && (failFast == nil || *failFast) {
		problems = append(problems, "nightly.yml integration-test must set fail-fast: false")
	}
	for _, r := range runs {
		if bareIntegrationTest.MatchString(r) {
			problems = append(problems, "nightly.yml integration-test still runs a bare `make integration-test`")
		}
	}
	problems = append(problems, nightlyIntegrationRunnerProblems(nightly)...)
	slices.Sort(problems)
	return problems
}

// nightlyPRRunnerChoice is the runner list of the nightly integration job on
// GitHub: with the repository variable CI_PR_RUNNER_LABEL set to pr-tier it
// asks for that label beside its pool label, so it cannot take a runner the
// merge queue waits for; with any other value the list is the pool's own.
const nightlyPRRunnerChoice = `fromJSON(vars.CI_PR_RUNNER_LABEL == 'pr-tier' && ` +
	`'["self-hosted","linux","x64","bigdisk-docker","pr-tier"]' || ` +
	`'["self-hosted","linux","x64","bigdisk-docker"]')`

// nightlyIntegrationRunnerProblems: on GitHub the nightly integration job
// takes bigdisk-docker, as ci.yml's runner_integration does (Tenant order
// 2026-11-27 17:18Z, #2434): a hosted runner's disk is too small for the
// integration image build. It also makes the choice of nightlyPRRunnerChoice.
func nightlyIntegrationRunnerProblems(nightly []byte) []string {
	var wf struct {
		Jobs map[string]struct {
			RunsOn string `yaml:"runs-on"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(nightly, &wf); err != nil {
		return []string{"nightly.yml: " + err.Error()}
	}
	runsOn := wf.Jobs["integration-test"].RunsOn
	var problems []string
	if strings.Contains(runsOn, "ubuntu-") {
		problems = append(problems, "nightly.yml integration-test runs on a hosted runner on GitHub: "+runsOn)
	}
	if !strings.Contains(runsOn, `"bigdisk-docker"`) {
		problems = append(problems, "nightly.yml integration-test must take bigdisk-docker on GitHub: "+runsOn)
	}
	if !strings.Contains(runsOn, nightlyPRRunnerChoice) {
		problems = append(problems, "nightly.yml integration-test must add pr-tier to its runner list when CI_PR_RUNNER_LABEL is pr-tier, and only then: "+runsOn)
	}
	return problems
}

func TestNightlyIntegrationMatchesCIShards(t *testing.T) {
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	nightly, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "nightly.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nightlyIntegrationProblems(ci, nightly) {
		t.Error(p)
	}
}

func TestNightlyIntegrationProblems_CanFail(t *testing.T) {
	ci := []byte(`jobs:
  integration:
    strategy:
      matrix:
        include:
          - shard: 1
            suites: integration-test-a integration-test-b
`)
	bad := []byte(`jobs:
  integration-test:
    steps:
      - run: XKMS_COMPOSE_SERVER=1 make integration-test
`)
	if p := nightlyIntegrationProblems(ci, bad); len(p) < 3 {
		t.Fatalf("serial nightly job: want missing-suite and bare-make problems, got %v", p)
	}
	hosted := []byte(`jobs:
  integration-test:
    runs-on: ${{ github.server_url == 'https://github.com' && 'ubuntu-latest' || 'bigdisk' }}
`)
	if p := nightlyIntegrationRunnerProblems(hosted); len(p) != 3 {
		t.Fatalf("hosted nightly integration job: want 3 runner problems, got %v", p)
	}
	for name, list := range map[string]string{
		"no choice":          `'["self-hosted","linux","x64","bigdisk-docker"]'`,
		"always pr-tier":     `'["self-hosted","linux","x64","bigdisk-docker","pr-tier"]'`,
		"choice reversed":    `vars.CI_PR_RUNNER_LABEL == 'pr-tier' && '["self-hosted","linux","x64","bigdisk-docker"]' || '["self-hosted","linux","x64","bigdisk-docker","pr-tier"]'`,
		"pool label swapped": `vars.CI_PR_RUNNER_LABEL == 'pr-tier' && '["self-hosted","linux","x64","pr-tier"]' || '["self-hosted","linux","x64","bigdisk-docker"]'`,
	} {
		noChoice := []byte("jobs:\n  integration-test:\n    runs-on: ${{ github.server_url == 'https://github.com' && fromJSON(" + list + ") || 'bigdisk' }}\n")
		p := nightlyIntegrationRunnerProblems(noChoice)
		if len(p) != 1 || !strings.Contains(p[0], "CI_PR_RUNNER_LABEL") {
			t.Fatalf("nightly runner list, %s: want the CI_PR_RUNNER_LABEL problem alone, got %v", name, p)
		}
	}
	good := []byte(`jobs:
  integration-test:
    runs-on: ${{ github.server_url == 'https://github.com' && fromJSON(vars.CI_PR_RUNNER_LABEL == 'pr-tier' && '["self-hosted","linux","x64","bigdisk-docker","pr-tier"]' || '["self-hosted","linux","x64","bigdisk-docker"]') || 'bigdisk' }}
    strategy:
      fail-fast: false
      matrix:
        include:
          - shard: 1
            suites: integration-test-a integration-test-b
    steps:
      - run: make clean-test-containers integration-images $SUITES
`)
	if p := nightlyIntegrationProblems(ci, good); len(p) != 0 {
		t.Fatalf("matching nightly job: want no problems, got %v", p)
	}
}
