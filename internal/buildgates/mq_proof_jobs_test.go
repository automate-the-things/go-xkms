package buildgates

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type proofWorkflow struct {
	Jobs map[string]struct {
		Steps []struct {
			Env map[string]string `yaml:"env"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// mqProofProblems lists each job preflight's MQ_PROOF_JOBS names. The v1.80
// proof lets a merge_group run skip such a job when a pull request run of the
// same tree passed it; since #3841 the merge queue runs every job itself, so
// the list must be there, for the step that reads it, and name none.
func mqProofProblems(body []byte) []string {
	var wf proofWorkflow
	if err := yaml.Unmarshal(body, &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	var problems []string
	found := false
	for name, job := range wf.Jobs {
		for _, s := range job.Steps {
			v, ok := s.Env["MQ_PROOF_JOBS"]
			if !ok {
				continue
			}
			found = found || name == "preflight"
			for _, line := range strings.Split(v, "\n") {
				if line = strings.TrimSpace(line); line != "" {
					problems = append(problems, name+"'s MQ_PROOF_JOBS names "+line+": a merge_group run would skip it on a pull request run's word")
				}
			}
		}
	}
	if !found {
		problems = append(problems, "preflight sets no MQ_PROOF_JOBS")
	}
	return problems
}

func TestMQProofJobsNameNoJob(t *testing.T) {
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range mqProofProblems(body) {
		t.Error(p)
	}
}

func TestMQProofProblemsCatchEachKey(t *testing.T) {
	workflow := func(value string) []byte {
		return []byte("jobs:\n  preflight:\n    steps:\n      - env:\n          " + value + "\n")
	}
	cases := []struct {
		name, value string
		want        []string
	}{
		{"empty", "MQ_PROOF_JOBS: ''", nil},
		{"blank lines", "MQ_PROOF_JOBS: \"\\n  \\n\"", nil},
		{"not set", "OTHER: x", []string{"preflight sets no MQ_PROOF_JOBS"}},
		{"one key", "MQ_PROOF_JOBS: 'image=Devcontainer build ['", []string{"names image="}},
		{"two keys", "MQ_PROOF_JOBS: \"lint=Lint [\\ncoverage=Coverage [\"", []string{"names lint=", "names coverage="}},
		{"a line that is no key", "MQ_PROOF_JOBS: coverage", []string{"names coverage"}},
	}
	for _, tc := range cases {
		got := mqProofProblems(workflow(tc.value))
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %q, want %d problems", tc.name, got, len(tc.want))
			continue
		}
		for i, want := range tc.want {
			if !strings.Contains(got[i], want) {
				t.Errorf("%s: got %q, want it to contain %q", tc.name, got[i], want)
			}
		}
	}
}
