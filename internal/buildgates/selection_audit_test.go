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

// auditScript is go-xkms' own front of the template's selection audit
// (#3841): it takes one job name for the full suite and one for the selection.
const auditScript = "scripts/ci-selection-audit.py"

// auditConstant matches a string constant of auditScript.
var auditConstant = regexp.MustCompile(`(?m)^(SELECT_STEP|UNHELD_JOB) = "([^"]+)"$`)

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
	selecting := 0
	for _, st := range names.Jobs["image"].Steps {
		if constants["SELECT_STEP"] != "" && strings.HasPrefix(st.Name, constants["SELECT_STEP"]) {
			selecting++
		}
	}
	if selecting != 1 {
		t.Errorf("SELECT_STEP %q names %d steps of the image job, want 1", constants["SELECT_STEP"], selecting)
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
