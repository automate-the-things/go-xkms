package buildgates

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// scopedRunMarker is what a job runs when a pull request run narrows it to
// the modules the diff reaches (scripts/nested-module-scope.sh). Such a job's
// green pull request result does not prove the tree, so the merge queue must
// run it in full: it must not be a key of MQ_PROOF_JOBS, the v1.80 proof that
// lets a merge_group run skip a job a green pull request run of the same
// tree passed.
const scopedRunMarker = "scripts/nested-module-scope.sh"

type proofWorkflow struct {
	Jobs map[string]struct {
		Strategy struct {
			Matrix struct {
				Include []map[string]string `yaml:"include"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			Env map[string]string `yaml:"env"`
			Run string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// mqProofProblems lists each MQ_PROOF_JOBS key whose job a pull request run
// may scope down, so that a merge_group run could skip tests that never ran.
func mqProofProblems(body []byte) []string {
	var wf proofWorkflow
	if err := yaml.Unmarshal(body, &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	var keys []string
	for _, s := range wf.Jobs["preflight"].Steps {
		if v, ok := s.Env["MQ_PROOF_JOBS"]; ok {
			for _, line := range strings.Split(v, "\n") {
				if key, _, ok := strings.Cut(strings.TrimSpace(line), "="); ok && key != "" {
					keys = append(keys, key)
				}
			}
		}
	}
	if len(keys) == 0 {
		return []string{"preflight sets no MQ_PROOF_JOBS"}
	}
	var problems []string
	for _, key := range keys {
		job := wf.Jobs[key]
		// The scope call may sit in a step or in a matrix leg's value.
		var texts []string
		for _, s := range job.Steps {
			texts = append(texts, s.Run)
		}
		for _, leg := range job.Strategy.Matrix.Include {
			for _, v := range leg {
				texts = append(texts, v)
			}
		}
		for _, text := range texts {
			if strings.Contains(text, scopedRunMarker) {
				problems = append(problems, "MQ_PROOF_JOBS lists "+key+", whose pull request run is scoped by "+scopedRunMarker+": a merge_group run would skip tests that never ran")
				break
			}
		}
	}
	return problems
}

func TestMQProofJobsExcludeScopedJobs(t *testing.T) {
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range mqProofProblems(body) {
		t.Error(p)
	}
}

func TestMQProofProblemsCatchAScopedKey(t *testing.T) {
	bad := []byte(`jobs:
  preflight:
    steps:
      - env:
          MQ_PROOF_JOBS: |
            lint=Devcontainer lint [
            nested-module-test=Nested Module Tests (
  lint:
    steps:
      - run: make lint
  nested-module-test:
    strategy:
      matrix:
        include:
          - leg: xkey
            scope: scripts/nested-module-scope.sh xkey changed.txt
            run: go test ./...
    steps:
      - run: echo "$LEG_SCOPE || exit 0; $LEG_RUN"
`)
	if got := mqProofProblems(bad); len(got) != 1 || !strings.Contains(got[0], "nested-module-test") {
		t.Errorf("got %q, want one problem naming nested-module-test", got)
	}
	good := []byte(strings.Replace(string(bad), "            nested-module-test=Nested Module Tests (\n", "", 1))
	if got := mqProofProblems(good); len(got) != 0 {
		t.Errorf("got %q, want none", got)
	}
}
