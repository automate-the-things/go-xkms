package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// #2772: per-job BuildKit builders and their _state volumes stayed on the
// runner hosts after their runs. The teardowns ran
// `docker buildx rm --force "$IT_BUILDER" || true`, which hides every failed
// rm, and buildx removes a docker-container builder only through its record
// under the Docker config and its state volume only through a live
// container. So every job that creates a named builder pairs it with an
// if: always() step that removes that same name, removes the BuildKit
// container and state volume by name as well, and lets no rm fail silently.

type teardownStep struct {
	ID   string            `yaml:"id"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	With map[string]string `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

var (
	// format('a-{0}-{1}', x, y) as the teardown's fallback builder name.
	teardownFormat = regexp.MustCompile(`format\('([^']*)'((?:,\s*[A-Za-z0-9_.-]+)*)\)`)
	// `docker buildx create ... --name <n>` in a run script.
	teardownCreate = regexp.MustCompile(`docker buildx create\b[^\n]*--name[= ]("?[^\s"]+"?)`)
	// a `docker buildx rm` (or a docker rm / volume rm) whose failure a
	// trailing `|| true` swallows.
	teardownSwallow = regexp.MustCompile(`docker (buildx rm|rm|volume rm)\b[^\n]*\|\|\s*true`)
	// a builder, its BuildKit container or its state volume on that line.
	teardownBuilderRef = regexp.MustCompile(`buildx rm|buildx_buildkit|IT_BUILDER|\$\{?node\b`)
	// the `$VAR` or `"$VAR"` a run removes with `docker buildx rm --force`.
	teardownRemove = regexp.MustCompile(`docker buildx rm --force "?\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?"?`)
)

// teardownFallback expands a format(...) expression into the
// ${{ ... }} template a setup step's name input uses.
func teardownFallback(expr string) string {
	m := teardownFormat.FindStringSubmatch(expr)
	if m == nil {
		return ""
	}
	out := m[1]
	var args []string
	for _, a := range strings.Split(m[2], ",") {
		if a = strings.TrimSpace(a); a != "" {
			args = append(args, a)
		}
	}
	for i, a := range args {
		out = strings.ReplaceAll(out, "{"+string(rune('0'+i))+"}", "${{ "+a+" }}")
	}
	return out
}

// buildxTeardownProblems lists each way the workflow lets a per-job named
// builder outlive its job.
func buildxTeardownProblems(file string, body []byte) []string {
	var problems []string
	for i, line := range strings.Split(string(body), "\n") {
		if teardownSwallow.MatchString(line) && teardownBuilderRef.MatchString(line) {
			problems = append(problems, file+":"+strconv.Itoa(i+1)+": a builder removal swallows its failure with || true")
		}
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []teardownStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &wf); err != nil {
		return append(problems, file+" does not parse: "+err.Error())
	}
	jobs := make([]string, 0, len(wf.Jobs))
	for j := range wf.Jobs {
		jobs = append(jobs, j)
	}
	sort.Strings(jobs)
	for _, j := range jobs {
		steps := wf.Jobs[j].Steps
		for i, s := range steps {
			where := file + " " + j + " step " + strconv.Itoa(i)
			switch {
			case strings.HasPrefix(s.Uses, buildxAction) && s.With["name"] != "":
				problems = append(problems, teardownForAction(where, s, steps[i+1:])...)
			case teardownCreate.MatchString(s.Run):
				name := strings.Trim(teardownCreate.FindStringSubmatch(s.Run)[1], `"`)
				if !teardownRemovedLiterally(name, steps[i+1:]) {
					problems = append(problems, where+" creates builder "+name+" with no later if: always() step running docker buildx rm --force "+name)
				}
			}
		}
	}
	return problems
}

// teardownForAction checks the teardown of a setup-buildx-action step that
// names its builder.
func teardownForAction(where string, setup teardownStep, later []teardownStep) []string {
	name := setup.With["name"]
	if setup.ID == "" {
		return []string{where + " names builder " + name + " but has no id, so no teardown can read its output"}
	}
	if setup.With["cleanup"] != "false" {
		// The action's own post step removes it; nothing more to pin.
		return nil
	}
	output := "steps." + setup.ID + ".outputs.name"
	var problems []string
	found := false
	for _, t := range later {
		m := teardownRemove.FindStringSubmatch(t.Run)
		if m == nil {
			continue
		}
		found = true
		v := m[1]
		if !strings.Contains(t.If, "always()") {
			problems = append(problems, where+": builder "+name+" is removed in a step without if: always()")
		}
		env := t.Env[v]
		if !strings.HasPrefix(env, "${{ "+output+" || ") {
			problems = append(problems, where+": the teardown's "+v+" is "+env+", want ${{ "+output+" || format(...) }}")
		}
		if fb := teardownFallback(env); fb != name {
			problems = append(problems, where+": the teardown falls back to "+fb+", but the builder is named "+name)
		}
		node := `buildx_buildkit_${` + v + `}0`
		if !strings.Contains(t.Run, node) {
			problems = append(problems, where+": the teardown does not remove "+node+" by name, so a builder buildx has no record of stays")
		}
		if !strings.Contains(t.Run, "docker rm --force --volumes") {
			problems = append(problems, where+": the teardown never removes the BuildKit container by name")
		}
		if !strings.Contains(t.Run, `docker volume rm "${node}_state"`) {
			problems = append(problems, where+": the teardown never removes the "+node+"_state volume")
		}
		if !strings.Contains(t.Run, `exit "$rc"`) {
			problems = append(problems, where+": the teardown does not exit with the removals' status")
		}
	}
	if !found {
		problems = append(problems, where+": builder "+name+" (cleanup: false) is never removed with docker buildx rm --force")
	}
	return problems
}

func teardownRemovedLiterally(name string, later []teardownStep) bool {
	for _, t := range later {
		if strings.Contains(t.If, "always()") && strings.Contains(t.Run, "docker buildx rm --force "+name) {
			return true
		}
	}
	return false
}

func TestCIBuildxBuildersNeverOutliveTheirJob(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(filepath.Dir(ciWorkflow), "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no workflows next to %s: %v", ciWorkflow, err)
	}
	named := 0
	for _, f := range files {
		body, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		named += strings.Count(string(body), "docker buildx rm --force")
		for _, p := range buildxTeardownProblems(filepath.Base(f), body) {
			t.Error(p)
		}
	}
	if named == 0 {
		t.Fatal("no workflow removes a builder: the rule checks nothing")
	}
}

// buildxTeardownFixture satisfies the rule; each case below breaks it once.
const buildxTeardownFixture = `
jobs:
  integration:
    steps:
      - name: Set up the image builder (self-hosted)
        id: buildx
        uses: docker/setup-buildx-action@0000000000000000000000000000000000000000 # v4
        with:
          driver: docker-container
          name: xkms-it-${{ github.run_id }}-${{ github.run_attempt }}-${{ strategy.job-index }}
          use: false
          cleanup: false
      - name: Remove the image builder
        if: always()
        env:
          IT_BUILDER: ${{ steps.buildx.outputs.name || format('xkms-it-{0}-{1}-{2}', github.run_id, github.run_attempt, strategy.job-index) }}
        run: |
          [ -n "${IT_BUILDER:-}" ] || exit 0
          node="buildx_buildkit_${IT_BUILDER}0"
          rc=0
          if ! out=$(docker buildx rm --force "$IT_BUILDER" 2>&1); then rc=1; fi
          if ! out=$(docker rm --force --volumes "$node" 2>&1); then rc=1; fi
          if ! out=$(docker volume rm "${node}_state" 2>&1); then rc=1; fi
          exit "$rc"
`

func TestCIBuildxTeardownProblemsCatchEachBreak(t *testing.T) {
	cases := []struct{ name, old, new, want string }{
		{"none", "", "", ""},
		{"rm swallowed", `if ! out=$(docker buildx rm --force "$IT_BUILDER" 2>&1); then rc=1; fi`, `docker buildx rm --force "$IT_BUILDER" || true`, "swallows its failure"},
		{"volume rm swallowed", `if ! out=$(docker volume rm "${node}_state" 2>&1); then rc=1; fi`, `docker volume rm "${node}_state" || true`, "swallows its failure"},
		{"never removed", `if ! out=$(docker buildx rm --force "$IT_BUILDER" 2>&1); then rc=1; fi`, "true", "is never removed"},
		{"not always", "        if: always()\n", "", "without if: always()"},
		{"no output", "${{ steps.buildx.outputs.name || format(", "${{ format(", "want ${{ steps.buildx.outputs.name || format"},
		{"fallback names another builder", "format('xkms-it-{0}", "format('xkms-img-{0}", "falls back to xkms-img-"},
		{"fallback drops the attempt", "-{1}-{2}', github.run_id, github.run_attempt, strategy.job-index", "-{1}', github.run_id, strategy.job-index", "falls back to"},
		{"no container by name", `docker rm --force --volumes "$node"`, `docker ps "$node"`, "BuildKit container by name"},
		{"no state volume", `docker volume rm "${node}_state"`, `docker volume ls "${node}_state"`, "_state volume"},
		{"status dropped", `exit "$rc"`, "exit 0", "removals' status"},
		{"setup without id", "        id: buildx\n", "", "has no id"},
		{"buildx create", "      - name: Remove the image builder\n", "      - name: other\n        run: docker buildx create --name other-builder\n      - name: Remove the image builder\n", "creates builder other-builder"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			src := buildxTeardownFixture
			if tc.old != "" {
				if !strings.Contains(src, tc.old) {
					t.Fatalf("fixture has no %q to replace", tc.old)
				}
				src = strings.Replace(src, tc.old, tc.new, 1)
			}
			problems := buildxTeardownProblems("ci.yml", []byte(src))
			if tc.want == "" {
				if len(problems) != 0 {
					t.Fatalf("valid fixture reported %q", problems)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %q", tc.want, problems)
		})
	}
}

// teardownFakeDocker logs each call and fails the removal its FAKE_* answer
// names with that answer on stderr, as docker does.
const teardownFakeDocker = `#!/bin/sh
echo "docker $*" >> "$FAKE_LOG"
case "$1 $2" in
  "buildx rm") err=$FAKE_BUILDX_RM ;;
  "rm --force") err=$FAKE_RM ;;
  "volume rm") err=$FAKE_VOLUME_RM ;;
  *) err= ;;
esac
if [ -n "$err" ]; then
  echo "$err" >&2
  exit 1
fi
exit 0
`

// TestCIBuilderRemovalOnTheLeakedPath runs each builder removal step of
// ci.yml, as Actions runs it, against a docker that answers each removal as
// told. #2772: the builder outlived its run when buildx had no record of it
// (or its rm failed) and `|| true` hid that, so the BuildKit container and
// its _state volume stayed. Each step must remove both by name and fail on
// any error but "not found".
func TestCIBuilderRemovalOnTheLeakedPath(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash to run the workflow steps")
	}
	body, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatal(err)
	}
	var wf struct {
		Jobs map[string]struct {
			Steps []teardownStep `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(body, &wf); err != nil {
		t.Fatalf("%s does not parse: %v", ciWorkflow, err)
	}
	const builder = "xkms-test-builder"
	node := "buildx_buildkit_" + builder + "0"
	rmNode := "docker rm --force --volumes " + node
	rmVolume := "docker volume rm " + node + "_state"
	cases := []struct {
		name               string
		buildx, rm, volume string
		wantFail           bool
		wantCalls          []string
	}{
		{"no buildx record removes container and volume by name", `ERROR: no builder "` + builder + `" found`, "", "", false, []string{rmNode, rmVolume}},
		{"failed buildx rm fails and still removes by name", "ERROR: failed to remove builder: permission denied", "", "", true, []string{rmNode, rmVolume}},
		{"container and volume already gone", "", "Error response from daemon: No such container: " + node, "Error response from daemon: get " + node + "_state: no such volume", false, []string{rmNode, rmVolume}},
		{"failed container rm fails", "", "Error response from daemon: cannot remove container: device or resource busy", "", true, []string{rmVolume}},
		{"failed volume rm fails", "", "", "Error response from daemon: remove volume: volume is in use", true, []string{rmNode}},
	}
	jobs := make([]string, 0, len(wf.Jobs))
	for j := range wf.Jobs {
		jobs = append(jobs, j)
	}
	sort.Strings(jobs)
	steps := 0
	for _, j := range jobs {
		for i, st := range wf.Jobs[j].Steps {
			m := teardownRemove.FindStringSubmatch(st.Run)
			if m == nil {
				continue
			}
			steps++
			for _, tc := range cases {
				t.Run(j+"/"+strconv.Itoa(i)+"/"+tc.name, func(t *testing.T) {
					dir := t.TempDir()
					bin := filepath.Join(dir, "bin")
					if err := os.Mkdir(bin, 0o755); err != nil {
						t.Fatal(err)
					}
					if err := os.WriteFile(filepath.Join(bin, "docker"), []byte(teardownFakeDocker), 0o755); err != nil {
						t.Fatal(err)
					}
					script := filepath.Join(dir, "step.sh")
					if err := os.WriteFile(script, []byte(st.Run), 0o600); err != nil {
						t.Fatal(err)
					}
					log := filepath.Join(dir, "calls.log")
					cmd := exec.Command(bash, "--noprofile", "--norc", "-eo", "pipefail", script)
					cmd.Dir = dir
					cmd.Env = []string{
						"PATH=" + bin + ":/usr/bin:/bin",
						"HOME=" + dir,
						"FAKE_LOG=" + log,
						m[1] + "=" + builder,
						"FAKE_BUILDX_RM=" + tc.buildx,
						"FAKE_RM=" + tc.rm,
						"FAKE_VOLUME_RM=" + tc.volume,
					}
					out, runErr := cmd.CombinedOutput()
					calls, err := os.ReadFile(log)
					if err != nil && !os.IsNotExist(err) {
						t.Fatal(err)
					}
					if failed := runErr != nil; failed != tc.wantFail {
						t.Errorf("step failed=%v, want %v (%v): %s", failed, tc.wantFail, runErr, out)
					}
					if tc.wantFail && !strings.Contains(string(out), "::error::") {
						t.Errorf("a failed removal reports no ::error::: %s", out)
					}
					for _, c := range tc.wantCalls {
						if !strings.Contains(string(calls), c+"\n") {
							t.Errorf("no %q among the calls %q", c, calls)
						}
					}
				})
			}
		}
	}
	if steps == 0 {
		t.Fatal("ci.yml has no builder removal step: the test checks nothing")
	}
}
