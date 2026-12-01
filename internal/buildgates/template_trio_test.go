package buildgates

import (
	"os"
	"strings"
	"testing"
)

// TestTemplateTrioV167 pins the DS-11081 rollout: ci.yml v1.67 ships with
// automerge.yml v13.4 (handbook 9272cac, its restart-held job and
// update_branch under CI_MERGE_QUEUE) and code-review.yml v5.14.4 (handbook
// 673f49f, #176), and preflight runs both new testdata files.
func TestTemplateTrioV167(t *testing.T) {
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
		{"ci.yml", "# ci-template: v1.67 ", []string{
			"run: python3 -I .github/workflows/testdata/code-review-v5144-tests.py .github/workflows/code-review.yml\n",
			"run: python3 -I .github/workflows/testdata/automerge-approvers-tests.py\n",
		}},
		{"automerge.yml", "# automerge v13.4 ", []string{
			"\n  restart-held:\n",
			"CI_MERGE_QUEUE: ${{ vars.CI_MERGE_QUEUE }}",
		}},
		{"code-review.yml", "# code-review-template: v5.14.4 ", nil},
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
	for _, name := range []string{"automerge-approvers-tests.py", "code-review-v5144-tests.py"} {
		st, err := os.Stat(dir + "testdata/" + name)
		if err != nil {
			t.Fatalf("stat testdata/%s: %v", name, err)
		}
		if st.Mode().Perm()&0o111 != 0 {
			t.Errorf("testdata/%s has an exec bit (DS-11006)", name)
		}
	}
}
