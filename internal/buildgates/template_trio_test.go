package buildgates

import (
	"os"
	"strings"
	"testing"
)

// TestTemplateTrioV170 pins the template trio: ci.yml v1.70 ships with
// automerge.yml v13.6 (handbook 02f7a05, its restart-held job, which reads
// CI Gate's `Report a held run (v1.70)` step, and update_branch under
// CI_MERGE_QUEUE) and code-review.yml v5.14.5 (handbook a2d7cf9), and
// preflight runs every testdata file they ship with.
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
		{"ci.yml", "# ci-template: v1.70 ", []string{
			"run: python3 -I .github/workflows/testdata/code-review-v5144-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/code-review-v5145-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/hold-tests.py\n",
			"run: python3 -I .github/workflows/testdata/automerge-approvers-tests.py\n",
		}},
		{"automerge.yml", "# automerge v13.6 ", []string{
			"\n  restart-held:\n",
			"CI_MERGE_QUEUE: ${{ vars.CI_MERGE_QUEUE }}",
		}},
		{"code-review.yml", "# code-review-template: v5.14.5 ", nil},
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
	for _, name := range []string{"automerge-approvers-tests.py", "code-review-v5144-tests.py", "code-review-v5145-tests.py", "hold-tests.py"} {
		st, err := os.Stat(dir + "testdata/" + name)
		if err != nil {
			t.Fatalf("stat testdata/%s: %v", name, err)
		}
		if st.Mode().Perm()&0o111 != 0 {
			t.Errorf("testdata/%s has an exec bit (DS-11006)", name)
		}
	}
}
