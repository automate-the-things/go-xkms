package buildgates

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// raceShardCall is how both variants of ci.yml's race job pick their
// packages (#2837): by measured weight, three parts, never by list position.
const raceShardCall = `| scripts/ci/race-shard.sh "$RACE_PART" 3)`

// raceJob is the part of ci.yml's race job this file pins.
type raceJob struct {
	Name     string `yaml:"name"`
	Strategy struct {
		Matrix struct {
			Part []int `yaml:"part"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []struct {
		Name string `yaml:"name"`
		If   string `yaml:"if"`
		Run  string `yaml:"run"`
	} `yaml:"steps"`
}

func readRaceJob(t *testing.T) raceJob {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	// Other jobs' matrix parts are names, not numbers: decode the race job
	// alone.
	var wf struct {
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	node, ok := wf.Jobs["race"]
	if !ok {
		t.Fatal("ci.yml has no race job")
	}
	var j raceJob
	if err := node.Decode(&j); err != nil {
		t.Fatalf("parse the race job: %v", err)
	}
	return j
}

// TestRaceJobRunsThreeWeightedShards pins the race job to three parts whose
// packages come from scripts/ci/race-shard.sh in both the toolchain-image
// and the native variant, with the shard script's test run first and the
// race flags unchanged.
func TestRaceJobRunsThreeWeightedShards(t *testing.T) {
	j := readRaceJob(t)
	if want := []int{1, 2, 3}; !slices.Equal(j.Strategy.Matrix.Part, want) {
		t.Errorf("race matrix.part = %v, want %v", j.Strategy.Matrix.Part, want)
	}
	if want := "Race Detector (${{ matrix.part }} of 3)"; j.Name != want {
		t.Errorf("race name = %q, want %q", j.Name, want)
	}

	var image, native int
	for _, s := range j.Steps {
		if !strings.Contains(s.Run, "go test -race") {
			continue
		}
		if strings.Contains(s.Run, "NR % 2") {
			t.Errorf("step %q still splits packages by list position", s.Name)
		}
		if !strings.Contains(s.Run, raceShardCall) {
			t.Errorf("step %q does not take its packages from %s", s.Name, raceShardCall)
		}
		test := strings.Index(s.Run, "scripts/ci/race-shard.test.sh")
		if test < 0 || test > strings.Index(s.Run, raceShardCall) {
			t.Errorf("step %q does not run scripts/ci/race-shard.test.sh before the split", s.Name)
		}
		if flags := "GOMEMLIMIT=10GiB GOMAXPROCS=8 go test -race -p 2 -timeout 75m"; !strings.Contains(s.Run, flags) {
			t.Errorf("step %q lost %q", s.Name, flags)
		}
		if strings.Contains(s.Run, "scripts/in-toolchain-image.sh") {
			image++
		} else {
			native++
		}
	}
	if image != 1 || native != 1 {
		t.Errorf("race test steps: %d toolchain-image, %d native; want 1 and 1", image, native)
	}

	for _, f := range []string{"race-shard.sh", "race-shard.test.sh", "race-weights.txt"} {
		if _, err := os.Stat("../../scripts/ci/" + f); err != nil {
			t.Errorf("scripts/ci/%s: %v", f, err)
		}
	}
}
