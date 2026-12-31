package buildgates

import (
	"os"
	"strings"
	"testing"
)

// TestTemplateTrioV170 pins the template trio: ci.yml v1.70 ships with
// automerge.yml v13.7 (its restart-held job, which reads CI Gate's `Report a
// held run (v1.70)` step, is its only job: no merge job, no schedule, no
// repository variable) and code-review.yml v5.14.8 (the config-only review
// class of v5.14.7 and the review tier of v5.14.6), and preflight runs every
// testdata file they ship with that runs inside this repository. The trio
// now pins ci.yml v1.81.1 (handbook 8db2d4e) and code-review.yml v5.18.0
// (handbook #236), whose v5.15.2 and v5.16.0 suites preflight runs;
// automerge.yml stays v13.7. The v5.23.0 suite and ci.yml's v1.86.0 suite
// import PyYAML, so template-harness runs them, with no step condition
// (TestCITemplateHarnessJob). code-review.yml is now v5.24.0 (a scoped round
// keeps its base, and the API reads allow for a slow path); its suite imports
// the standard library only, so preflight runs it.
func TestTemplateTrioV170(t *testing.T) {
	const dir = "../../.github/workflows/"
	read := func(name string) string {
		t.Helper()
		b, err := os.ReadFile(dir + name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		return string(b)
	}
	cases := []struct {
		file   string
		prefix string
		wants  []string
	}{
		{"ci.yml", "# ci-template: v1.87.0 ", []string{
			"run: python3 -I .github/workflows/testdata/ci-docs-push-tests.py\n",
			"run: python3 -I .github/workflows/testdata/ci-download-timeout-tests.py\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5144-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5145-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5147-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5152-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5160-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5161-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5211-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5212-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5220-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5240-tests.py .github/workflows/code-review.yml\n",
			"\n      - name: Code review workflow tests (v5.23.0)\n        run: python3 -I .github/workflows/testdata/code-review-v5230-tests.py .github/workflows/code-review.yml\n",
			"\n      - name: Scoped pull request tests\n        run: python3 -I .github/workflows/testdata/ci-v186-tests.py\n",
			"run: python3 -I .github/workflows/testdata/hold-tests.py\n",
		}},
		{"automerge.yml", "# automerge v13.8: ", []string{
			"\n  restart-held:\n",
		}},
		{"code-review.yml", "# code-review-template: v5.24.0 ", nil},
	}
	// automerge v13.7 removed the merge job, its schedule, and every secret
	// and repository variable it read.
	for _, gone := range []string{"\n  merge:\n", "schedule:", "secrets.", "vars."} {
		if strings.Contains(read("automerge.yml"), gone) {
			t.Errorf("automerge.yml still carries %q, which v13.7 removed", gone)
		}
	}
	if _, err := os.Stat(dir + "testdata/automerge-approvers-tests.py"); err == nil {
		t.Errorf("testdata/automerge-approvers-tests.py tests the approver list automerge v13.7 removed")
	}
	for _, c := range cases {
		src := read(c.file)
		if !strings.HasPrefix(src, c.prefix) {
			t.Errorf("%s does not start with %q", c.file, c.prefix)
		}
		for _, want := range c.wants {
			if !strings.Contains(src, want) {
				t.Errorf("%s lacks %q", c.file, want)
			}
		}
	}
	for _, name := range []string{"code-review-v5144-tests.py", "code-review-v5145-tests.py", "code-review-v5147-tests.py", "code-review-v5152-tests.py", "code-review-v5160-tests.py", "code-review-v5161-tests.py", "code-review-v5230-tests.py", "code-review-v5240-tests.py", "hold-tests.py", "ci-docs-push-tests.py", "ci-download-timeout-tests.py"} {
		st, err := os.Stat(dir + "testdata/" + name)
		if err != nil {
			t.Fatalf("stat testdata/%s: %v", name, err)
		}
		if st.Mode().Perm()&0o111 != 0 {
			t.Errorf("testdata/%s has an exec bit (DS-11006)", name)
		}
	}
}
