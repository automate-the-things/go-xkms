package buildgates

import (
	"os"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// raceFoldWorkflow is the part of ci.yml the #2690 race fold reads.
type raceFoldWorkflow struct {
	Jobs map[string]struct {
		Needs    yaml.Node `yaml:"needs"`
		Strategy struct {
			Matrix struct {
				Part []string `yaml:"part"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			If  string            `yaml:"if"`
			Env map[string]string `yaml:"env"`
			Run string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// raceFoldNeeds returns a job's needs, a list or a single name.
func raceFoldNeeds(n yaml.Node) []string {
	switch n.Kind {
	case yaml.ScalarNode:
		return []string{n.Value}
	case yaml.SequenceNode:
		var out []string
		for _, c := range n.Content {
			out = append(out, c.Value)
		}
		return out
	}
	return nil
}

// raceFoldProblems checks #2690's hosted-legs change: the Race Detector job
// is the coverage job's race-1 and race-2 parts, no job, gate key or merge
// queue proof key names the old race job, and coverage-total neither needs
// image-build nor reads any of its outputs.
func raceFoldProblems(body []byte) []string {
	var wf raceFoldWorkflow
	if err := yaml.Unmarshal(body, &wf); err != nil {
		return []string{"ci.yml does not parse: " + err.Error()}
	}
	var problems []string
	if _, ok := wf.Jobs["race"]; ok {
		problems = append(problems, "a race job remains: its parts belong to coverage")
	}
	cov, ok := wf.Jobs["coverage"]
	if !ok {
		return append(problems, "no coverage job")
	}
	parts := map[string]bool{}
	for _, p := range cov.Strategy.Matrix.Part {
		parts[p] = true
	}
	for _, p := range []string{"race-1", "race-2"} {
		if !parts[p] {
			problems = append(problems, "coverage's matrix has no part "+p)
		}
	}
	raceRun := false
	for _, s := range cov.Steps {
		if strings.Contains(s.Run, "go test -race") && strings.Contains(s.Run, "frost") {
			raceRun = true
		}
	}
	if !raceRun {
		problems = append(problems, "coverage runs no go test -race over the FROST backend tag set")
	}
	for name, job := range wf.Jobs {
		for _, n := range raceFoldNeeds(job.Needs) {
			if n == "race" {
				problems = append(problems, name+" needs the removed race job")
			}
		}
		for _, s := range job.Steps {
			if strings.Contains(s.Run, "needs.race.") || strings.Contains(s.If, "needs.race.") {
				problems = append(problems, name+" reads needs.race")
			}
			if v, ok := s.Env["MQ_PROOF_JOBS"]; ok {
				for _, line := range strings.Split(v, "\n") {
					if key, _, _ := strings.Cut(strings.TrimSpace(line), "="); key == "race" {
						problems = append(problems, "MQ_PROOF_JOBS keeps the removed race key")
					}
				}
			}
		}
	}
	total, ok := wf.Jobs["coverage-total"]
	if !ok {
		return append(problems, "no coverage-total job")
	}
	for _, n := range raceFoldNeeds(total.Needs) {
		if n == "image-build" {
			problems = append(problems, "coverage-total needs image-build")
		}
	}
	for _, s := range total.Steps {
		texts := []string{s.If, s.Run}
		for _, v := range s.Env {
			texts = append(texts, v)
		}
		for _, t := range texts {
			if strings.Contains(t, "needs.image-build.") {
				problems = append(problems, "coverage-total reads needs.image-build, which it no longer needs")
			}
		}
	}
	return problems
}

func TestRaceFoldedIntoCoverage(t *testing.T) {
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range raceFoldProblems(body) {
		t.Error(p)
	}
}

func TestRaceFoldProblemsCatchEachBreak(t *testing.T) {
	good := `jobs:
  preflight:
    steps:
      - env:
          MQ_PROOF_JOBS: |
            coverage=Devcontainer coverage [
  image-build:
    steps:
      - run: make build
  coverage:
    needs: [preflight, image-build]
    strategy:
      matrix:
        part: ['1', race-1, race-2]
    steps:
      - run: go test -race -tags=pkcs11,frost ./...
  coverage-total:
    needs: [preflight, coverage]
    steps:
      - run: make coverage-total
  ci-gate:
    needs: [coverage, coverage-total]
    steps:
      - run: check coverage "${{ needs.coverage.result }}" code
`
	if got := raceFoldProblems([]byte(good)); len(got) != 0 {
		t.Fatalf("good workflow: got %q, want none", got)
	}
	cases := []struct {
		name, old, new, want string
	}{
		{"race job kept", "  coverage-total:\n", "  race:\n    steps:\n      - run: go test -race ./...\n  coverage-total:\n", "a race job remains"},
		{"race part missing", "race-1, race-2]", "race-1]", "no part race-2"},
		{"race command gone", "go test -race -tags=pkcs11,frost ./...", "make coverage-unit-shard", "runs no go test -race"},
		{"gate needs race", "needs: [coverage, coverage-total]", "needs: [coverage, coverage-total, race]", "ci-gate needs the removed race job"},
		{"gate reads race", "code\n", "code\n          check race \"${{ needs.race.result }}\" full\n", "ci-gate reads needs.race"},
		{"proof key kept", "coverage=Devcontainer coverage [\n", "coverage=Devcontainer coverage [\n            race=Race Detector (\n", "MQ_PROOF_JOBS keeps the removed race key"},
		{"total needs image-build", "needs: [preflight, coverage]", "needs: [preflight, image-build, coverage]", "coverage-total needs image-build"},
		{"total reads image-build", "make coverage-total", "echo ${{ needs.image-build.outputs.tag }}", "coverage-total reads needs.image-build"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			bad := strings.Replace(good, c.old, c.new, 1)
			if bad == good {
				t.Fatalf("the case's edit %q matched nothing", c.old)
			}
			got := raceFoldProblems([]byte(bad))
			found := false
			for _, p := range got {
				if strings.Contains(p, c.want) {
					found = true
				}
			}
			if !found {
				t.Errorf("got %q, want a problem containing %q", got, c.want)
			}
		})
	}
}
