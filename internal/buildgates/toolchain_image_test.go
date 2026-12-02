package buildgates

import (
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// toolchainImageWorkflow is the part of toolchain-image.yml (ci-template
// v1.77) this gate reads.
type toolchainImageWorkflow struct {
	On          map[string]yaml.Node `yaml:"on"`
	Permissions map[string]string    `yaml:"permissions"`
	Jobs        map[string]struct {
		Permissions map[string]string `yaml:"permissions"`
	} `yaml:"jobs"`
}

// toolchainImageProblems lists what breaks the v1.77 shape: the workflow runs
// on a push to main and a dispatch only, and `packages: write` sits on its
// one job alone.
func toolchainImageProblems(data []byte) []string {
	var wf toolchainImageWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		return []string{"parse: " + err.Error()}
	}
	var problems []string
	triggers := make([]string, 0, len(wf.On))
	for k := range wf.On {
		triggers = append(triggers, k)
	}
	slices.Sort(triggers)
	if !slices.Equal(triggers, []string{"push", "workflow_dispatch"}) {
		problems = append(problems, "triggers are "+strings.Join(triggers, ",")+", want push,workflow_dispatch")
	}
	if push, ok := wf.On["push"]; ok {
		var p struct {
			Branches []string `yaml:"branches"`
		}
		if err := push.Decode(&p); err != nil || !slices.Equal(p.Branches, []string{"main"}) {
			problems = append(problems, "push is not limited to branches [main]")
		}
	}
	if v, ok := wf.Permissions["packages"]; ok && v != "read" && v != "none" {
		problems = append(problems, "workflow-level permissions grant packages: "+v)
	}
	if len(wf.Jobs) != 1 {
		problems = append(problems, "toolchain-image.yml must have exactly one job")
	}
	for name, j := range wf.Jobs {
		if j.Permissions["packages"] != "write" {
			problems = append(problems, "job "+name+" lacks packages: write")
		}
	}
	return problems
}

func TestToolchainImageWorkflowV177(t *testing.T) {
	const path = "../../.github/workflows/toolchain-image.yml"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	for _, p := range toolchainImageProblems(data) {
		t.Errorf("%s: %s", path, p)
	}
}

func TestToolchainImageWorkflowV177CanFail(t *testing.T) {
	const good = `on:
  push:
    branches: [main]
  workflow_dispatch:
permissions:
  contents: read
jobs:
  publish:
    permissions:
      contents: read
      packages: write
`
	cases := []struct{ name, old, new, want string }{
		{"good", "", "", ""},
		{"pull_request trigger", "  workflow_dispatch:\n", "  workflow_dispatch:\n  pull_request:\n", "triggers are"},
		{"push on any branch", "    branches: [main]\n", "    branches: [main, dev]\n", "push is not limited"},
		{"workflow-level write", "permissions:\n  contents: read\njobs", "permissions:\n  contents: read\n  packages: write\njobs", "workflow-level permissions"},
		{"job without write", "      packages: write\n", "      packages: read\n", "lacks packages: write"},
		{"a second job", "jobs:\n", "jobs:\n  other:\n    permissions:\n      packages: write\n", "exactly one job"},
	}
	for _, c := range cases {
		got := strings.Join(toolchainImageProblems([]byte(strings.Replace(good, c.old, c.new, 1))), "; ")
		if c.want == "" && got != "" {
			t.Errorf("%s: unexpected problems: %s", c.name, got)
		}
		if c.want != "" && !strings.Contains(got, c.want) {
			t.Errorf("%s: problems %q lack %q", c.name, got, c.want)
		}
	}
}

// TestCIIntegrationPathsV176 pins ci-template v1.76 (a) in ci.yml: the
// CUSTOMIZE pattern, preflight's integration_paths output, the integration
// job's need of it and CI Gate's skip of a full job on a pull request.
func TestCIIntegrationPathsV176(t *testing.T) {
	const path = "../../.github/workflows/ci.yml"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	ci := string(data)
	for _, want := range []string{
		"\n  INTEGRATION_PATTERN: '.'\n",
		"      integration_paths: ${{ steps.diff.outputs.integration_paths }}   # v1.76\n",
		"          docs_only=false lint_gates=true integration_paths=true\n",
		"          if [ \"$EVENT\" = pull_request ] && [ \"$CI_FULL_TIER\" = true ]; then\n",
		"grep -qE \"$INTEGRATION_PATTERN\" || integration_paths=false\n",
		"          echo \"integration_paths=$integration_paths\" >> \"$GITHUB_OUTPUT\"\n",
		"needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.integration_paths != 'false' }}\n",
		"          INTEGRATION_SEL: ${{ needs.preflight.outputs.integration_paths != 'false' }}\n",
		"          PULL: ${{ github.event_name == 'pull_request' }}   # v1.76\n",
		"elif [ \"$3\" = full ] && [ \"${PULL}\" = true ] && [ \"${INTEGRATION_SEL}\" != true ]; then\n                  echo \"SKIP $1 (no changed file matches INTEGRATION_PATTERN)\"\n",
		// v1.73: a draft's held PR run skips CI Gate under the merge queue.
		"&& !(github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' && startsWith(needs.preflight.outputs.hold, 'draft')) }}\n",
		// v1.77: ci-images pulls the toolchain image from the cache first.
		"      - name: Pull the toolchain image from the registry cache\n        id: tcache\n        if: ${{ env.CI_PUBLISH == 'true' }}\n",
		"GHCR_TOKEN: ${{ github.server_url == 'https://github.com' && secrets.GITHUB_TOKEN || '' }}   # v1.77: packages: read\n",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("%s lacks %q", path, want)
		}
	}
	if strings.Index(ci, "id: tcache") > strings.Index(ci, "      - name: Publish the CI images\n") {
		t.Errorf("%s: the toolchain cache pull must come before Publish the CI images", path)
	}
}
