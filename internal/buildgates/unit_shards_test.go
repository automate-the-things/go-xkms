package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// DS-11234 (CI Wave 1): the race job and the Devcontainer job's coverage run
// became one unit run (-race, -coverprofile, the union of both tag sets),
// split into matrix shards whose profiles a coverage gate merges and holds to
// COVERAGE_THRESHOLD. These tests pin that shape so no part of the old two
// runs drops out.

const (
	unitCoverageJob   = "unit-coverage"
	unitShardScript   = "scripts/unit-shards.sh"
	coverageThreshold = "90"
)

type unitWorkflow struct {
	Env  map[string]string `yaml:"env"`
	Jobs map[string]struct {
		Name     string    `yaml:"name"`
		Needs    needsList `yaml:"needs"`
		Strategy struct {
			FailFast *bool `yaml:"fail-fast"`
			Matrix   struct {
				Shard []string `yaml:"shard"`
			} `yaml:"matrix"`
		} `yaml:"strategy"`
		Steps []struct {
			If  string `yaml:"if"`
			Run string `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

func readUnitWorkflow(t *testing.T) unitWorkflow {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var wf unitWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	return wf
}

// makeVarWords returns the words of a simple `NAME := value` Makefile line.
func makeVarWords(t *testing.T, mk, name string) []string {
	t.Helper()
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + ` := (.*)$`).FindStringSubmatch(mk)
	if m == nil {
		t.Fatalf("Makefile has no %s := line", name)
	}
	return strings.Fields(m[1])
}

func TestCIUnitRunReplacesTheRaceJob(t *testing.T) {
	wf := readUnitWorkflow(t)
	for id, j := range wf.Jobs {
		if id == "race" || strings.Contains(strings.ToLower(j.Name), "race detector") {
			t.Errorf("ci.yml job %s (%q) remains; the unit shards run -race", id, j.Name)
		}
	}
	gate := wf.Jobs["ci-gate"]
	for _, need := range []string{unitJob, unitCoverageJob} {
		if !slices.Contains(gate.Needs, need) {
			t.Errorf("ci-gate needs %v, want %s", gate.Needs, need)
		}
	}
	if got := wf.Env["COVERAGE_THRESHOLD"]; got != coverageThreshold {
		t.Errorf("COVERAGE_THRESHOLD = %q, want %s", got, coverageThreshold)
	}
}

func TestCIUnitMatrixMatchesTheMakefile(t *testing.T) {
	mk := readMakefile(t)
	want := append(makeVarWords(t, mk, "UNIT_SHARDS"), makeVarWords(t, mk, "UNIT_NAMED_SHARDS")...)
	wf := readUnitWorkflow(t)
	u := wf.Jobs[unitJob]
	if !slices.Equal(u.Strategy.Matrix.Shard, want) {
		t.Errorf("%s matrix.shard = %v, want UNIT_SHARDS + UNIT_NAMED_SHARDS = %v", unitJob, u.Strategy.Matrix.Shard, want)
	}
	if u.Strategy.FailFast == nil || *u.Strategy.FailFast {
		t.Errorf("%s strategy.fail-fast must be false so every shard reports", unitJob)
	}
	runs := false
	for _, s := range u.Steps {
		if strings.Contains(s.Run, "make unit-test-shard-$SHARD ") {
			runs = true
		}
	}
	if !runs {
		t.Errorf("%s has no step running make unit-test-shard-$SHARD", unitJob)
	}
	if !strings.Contains(mk, "\n$(addprefix unit-test-shard-,$(UNIT_SHARDS)): unit-test-shards-check ") {
		t.Errorf("Makefile: the numbered unit shards must depend on unit-test-shards-check (the partition proof)")
	}
	for _, n := range makeVarWords(t, mk, "UNIT_NAMED_SHARDS") {
		if !strings.Contains(mk, "\nunit-test-shard-"+n+":\n") {
			t.Errorf("Makefile has no unit-test-shard-%s rule", n)
		}
	}
	pats := regexp.MustCompile(`'[^']*'`).FindAllString(regexp.MustCompile(`(?m)^UNIT_SHARD_PATTERNS := (.*)$`).FindString(mk), -1)
	if numbered := makeVarWords(t, mk, "UNIT_SHARDS"); len(pats)+1 != len(numbered) {
		t.Errorf("UNIT_SHARD_PATTERNS has %d patterns, want len(UNIT_SHARDS)-1 = %d", len(pats), len(numbered)-1)
	}
}

func TestUnitShardRunKeepsRaceCoverageAndTags(t *testing.T) {
	mk := readMakefile(t)
	flags := regexp.MustCompile(`(?m)^UNIT_TEST_FLAGS := (.*)$`).FindStringSubmatch(mk)
	if flags == nil || !strings.Contains(flags[1], "-race") || !strings.Contains(flags[1], "$(UNIT_TAGS)") {
		t.Fatalf("UNIT_TEST_FLAGS must carry -race and $(UNIT_TAGS), got %v", flags)
	}
	tags := makeVarWords(t, mk, "UNIT_TAGS")
	testTags := makeVarWords(t, mk, "TEST_TAGS")
	// The old race job's tags plus the old coverage run's TEST_TAGS.
	for _, tag := range []string{"$(TEST_TAGS)", "pkcs8", "awskms", "gcpkms", "azurekv", "pkcs11", "vault"} {
		if !slices.Contains(tags, tag) {
			t.Errorf("UNIT_TAGS %v lacks %s", tags, tag)
		}
	}
	for _, tag := range []string{"codec_cbor", "codec_json", "codec_msgpack", "frost", "tpm_simulator"} {
		if !slices.Contains(testTags, tag) {
			t.Errorf("TEST_TAGS %v lacks %s", testTags, tag)
		}
	}
	for _, want := range []string{"-coverprofile=$(UNIT_SHARD_DIR)/unit-", "softhsm2-util --init-token --slot 0", "unit-coverage-gate:", "COVERAGE_THRESHOLD"} {
		if !strings.Contains(mk, want) {
			t.Errorf("Makefile lacks %q", want)
		}
	}
	for n, want := range map[string]string{
		"nofrost": "test-nofrost",
		"noui":    "test-noui",
		"web":     "test-scripts test-web check-wailsjs",
	} {
		rule := "\nunit-test-shard-" + n + ":\n"
		i := strings.Index(mk, rule)
		if i < 0 {
			t.Errorf("Makefile has no unit-test-shard-%s rule", n)
			continue
		}
		recipe, _, _ := strings.Cut(mk[i+len(rule):], "\n")
		if !strings.Contains(recipe, "$(MAKE) --no-print-directory "+want+";") {
			t.Errorf("unit-test-shard-%s recipe %q does not run %s", n, recipe, want)
		}
	}
	wf := readUnitWorkflow(t)
	gated := false
	for _, s := range wf.Jobs[unitCoverageJob].Steps {
		if strings.Contains(s.Run, "make unit-coverage-gate") && strings.Contains(s.Run, "COVERAGE_THRESHOLD=$COVERAGE_THRESHOLD") {
			gated = true
		}
	}
	if !gated {
		t.Errorf("%s has no make unit-coverage-gate COVERAGE_THRESHOLD=$COVERAGE_THRESHOLD step", unitCoverageJob)
	}
	if !slices.Contains(wf.Jobs[unitCoverageJob].Needs, unitJob) {
		t.Errorf("%s must need %s", unitCoverageJob, unitJob)
	}
}

// TestUnitShardScriptPartition runs the partition script on a fixed list:
// first matching pattern wins, the last shard takes the rest, and check
// refuses an empty shard.
func TestUnitShardScriptPartition(t *testing.T) {
	script := filepath.Join(repoRoot, unitShardScript)
	const mod = "example.com/m"
	in := strings.Join([]string{mod, mod + "/pkg/a", mod + "/pkg/a/b", mod + "/pkg/c", mod + "/cmd/x"}, "\n") + "\n"
	pats := []string{"^pkg/a(/|$)", "^cmd/"}
	run := func(args ...string) (string, error) {
		cmd := exec.Command("bash", append([]string{script}, args...)...)
		cmd.Stdin = strings.NewReader(in)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	want := map[string][]string{
		"1": {mod + "/pkg/a", mod + "/pkg/a/b"},
		"2": {mod + "/cmd/x"},
		"3": {mod, mod + "/pkg/c"},
	}
	for n, w := range want {
		out, err := run(append([]string{"list", n, mod}, pats...)...)
		if err != nil {
			t.Fatalf("list %s: %v\n%s", n, err, out)
		}
		if got := strings.Fields(out); !slices.Equal(got, w) {
			t.Errorf("shard %s = %v, want %v", n, got, w)
		}
	}
	if out, err := run(append([]string{"check", mod}, pats...)...); err != nil {
		t.Errorf("check: %v\n%s", err, out)
	}
	if out, err := run("check", mod, "^pkg/a", "^nothing/"); err == nil {
		t.Errorf("check passed with an empty shard:\n%s", out)
	}
}
