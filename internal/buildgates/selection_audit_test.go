package buildgates

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// auditScript is go-xkms' own front of the template's selection audit
// (#3841): it takes one job name for the full suite and one for the selection.
const auditScript = "scripts/ci-selection-audit.py"

// auditConstant matches a string constant of auditScript.
var auditConstant = regexp.MustCompile(`(?m)^([A-Z]+_[A-Z_]+) = "([^"]+)"$`)

// ciNames holds the display names of ci.yml, which the audit finds jobs and
// steps by, and the checkout input it depends on.
type ciNames struct {
	Jobs map[string]struct {
		Name  string `yaml:"name"`
		Steps []struct {
			Name string `yaml:"name"`
			With struct {
				SparseCheckout string `yaml:"sparse-checkout"`
			} `yaml:"with"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// jobsNamed returns the keys of the jobs whose display name has the prefix.
func (n ciNames) jobsNamed(prefix string) []string {
	var keys []string
	for key, j := range n.Jobs {
		if strings.HasPrefix(j.Name, prefix) {
			keys = append(keys, key)
		}
	}
	return sorted(keys)
}

// TestSelectionAuditNamesTheJobs checks each name the nightly audit looks for
// against the job or step of ci.yml that has it. The audit itself fails on a
// run without the job; this test fails before the rename lands.
func TestSelectionAuditNamesTheJobs(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var names ciNames
	if err := yaml.Unmarshal(data, &names); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	script, err := os.ReadFile(filepath.Join("../..", auditScript))
	if err != nil {
		t.Fatalf("read %s: %v", auditScript, err)
	}
	constants := map[string]string{}
	for _, m := range auditConstant.FindAllStringSubmatch(string(script), -1) {
		constants[m[1]] = m[2]
	}

	_, run, env := stepWithScript(t, readCI(t), "affected-audit", "python3 -I "+auditScript)
	for _, arg := range []string{`--full-job "$FULL_JOB"`, `--selection-job "$SELECTION_JOB"`} {
		if !strings.Contains(run, arg) {
			t.Errorf("the audit step does not pass %s", arg)
		}
	}
	for _, tc := range []struct{ what, prefix, job string }{
		{"FULL_JOB", env["FULL_JOB"], "coverage"},
		{"SELECTION_JOB", env["SELECTION_JOB"], "image"},
		{"UNHELD_JOB", constants["UNHELD_JOB"], "lint"},
		{"GATE_JOB", constants["GATE_JOB"], gateJob},
		{"SDK_JOB", constants["SDK_JOB"], "nested-module-test"},
	} {
		if tc.prefix == "" {
			t.Errorf("%s is empty", tc.what)
			continue
		}
		if got := names.jobsNamed(tc.prefix); !slices.Equal(got, []string{tc.job}) {
			t.Errorf("%s %q names the jobs %v, want %s alone", tc.what, tc.prefix, got, tc.job)
		}
	}

	// The full job runs the race shards, the selection job the selector.
	stepWithScript(t, readCI(t), "image", affectedScript+" select")
	for _, key := range []string{"SELECT_STEP", "TEST_STEP"} {
		steps := 0
		for _, st := range names.Jobs["image"].Steps {
			if constants[key] != "" && strings.HasPrefix(st.Name, constants[key]) {
				steps++
			}
		}
		if steps != 1 {
			t.Errorf("%s %q names %d steps of the image job, want 1", key, constants[key], steps)
		}
	}

	// The nightly's own failures are judged, so the audit waits for both jobs.
	for _, need := range []string{"coverage", "nested-module-test"} {
		if !slices.Contains(readCI(t).Jobs["affected-audit"].Needs, need) {
			t.Errorf("the audit job does not wait for %s", need)
		}
	}
	// The log lines that tell whether a pull request run had the sdk/go suite.
	for _, tc := range []struct{ key, file string }{
		{"SDK_RAN", "Makefile"}, {"SDK_LEFT_OUT", "scripts/nested-module-scope.sh"},
	} {
		data, err := os.ReadFile(filepath.Join(repoRoot, tc.file))
		if err != nil {
			t.Fatal(err)
		}
		if constants[tc.key] == "" || strings.Count(string(data), constants[tc.key]) != 1 {
			t.Errorf("%s %q is not in one line of %s", tc.key, constants[tc.key], tc.file)
		}
	}

	// The job checks out these files and nothing else.
	var files []string
	for _, st := range names.Jobs["affected-audit"].Steps {
		files = append(files, strings.Fields(st.With.SparseCheckout)...)
	}
	for _, want := range []string{"go.mod", affectedScript, auditScript} {
		if !slices.Contains(files, want) {
			t.Errorf("the audit job does not check out %s: %v", want, files)
		}
	}
}

// partFormat matches a format() call of the coverage job's name.
var partFormat = regexp.MustCompile(`format\('([^']*)', matrix\.part\)`)

// TestSelectionAuditRecordsTheCoverageParts compares the coverage jobs of the
// recorded API answers with the parts ci.yml has: a full run lists one job for
// each part under its name, a run that skips the job one under the bare
// expression. A part that is split or renamed fails here until the answers,
// which the audit's own tests go through part by part, have it too.
func TestSelectionAuditRecordsTheCoverageParts(t *testing.T) {
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var names ciNames
	if err := yaml.Unmarshal(data, &names); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	expr := names.Jobs["coverage"].Name
	var parts []string
	for part := range coverageParts {
		name := partFormat.ReplaceAllStringFunc(expr, func(call string) string {
			return "'" + strings.ReplaceAll(partFormat.FindStringSubmatch(call)[1], "{0}", part) + "'"
		})
		parts = append(parts, renderExprs(t, name, map[string]any{"matrix.part": part}))
	}

	const recorded = "../../.github/workflows/testdata/ci-selection-audit.json"
	if data, err = os.ReadFile(recorded); err != nil {
		t.Fatalf("read %s: %v", recorded, err)
	}
	var answers map[string]json.RawMessage
	if err := json.Unmarshal(data, &answers); err != nil {
		t.Fatalf("parse %s: %v", recorded, err)
	}
	_, _, env := stepWithScript(t, readCI(t), "affected-audit", "python3 -I "+auditScript)
	for _, tc := range []struct {
		run  string
		want []string
	}{
		{"10", parts}, {"90", parts}, {"50", []string{expr}}, {"60", []string{expr}},
	} {
		var list struct {
			Total int `json:"total_count"`
			Jobs  []struct {
				Name string `json:"name"`
			} `json:"jobs"`
		}
		if err := json.Unmarshal(answers["/repos/o/m/actions/runs/"+tc.run+"/jobs?per_page=100"], &list); err != nil {
			t.Fatalf("the jobs of run %s: %v", tc.run, err)
		}
		if list.Total != len(list.Jobs) {
			t.Errorf("run %s: total_count %d for %d jobs", tc.run, list.Total, len(list.Jobs))
		}
		var got []string
		for _, j := range list.Jobs {
			if strings.HasPrefix(j.Name, env["FULL_JOB"]) {
				got = append(got, j.Name)
			}
		}
		if !slices.Equal(sorted(got), sorted(tc.want)) {
			t.Errorf("run %s records the coverage jobs\n%q\nwant\n%q", tc.run, sorted(got), sorted(tc.want))
		}
	}
}

// TestSelectionAuditFindsAMiss runs the audit's own tests on recorded API
// answers: a failed package no pull request selected is reported, a selected
// one is not, and a run without the named job is an error.
func TestSelectionAuditFindsAMiss(t *testing.T) {
	const tests = ".github/workflows/testdata/ci-selection-audit-tests.py"
	cmd := exec.CommandContext(t.Context(), "python3", "-I", tests)
	cmd.Dir = "../.."
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s: %v\n%s", tests, err, out)
	}
	stepWithScript(t, readCI(t), scheduleGuardJob, "python3 -I "+tests)
}
