package buildgates

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// #2690: the Integration images are keyed on a content hash of their inputs
// (scripts/integration-images-key.sh) and reused across runs, merge queue
// groups included, through scripts/ci-registry.sh handoff find/save. These
// gates pin the key's inputs, the find/save contract and the images job's
// wiring, and the Integration matrix split.

const imagesKeyScript = "scripts/integration-images-key.sh"

var imagesKeyRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// repoPath is name under the repository root as an absolute path: the
// scripts run in a temporary directory.
func repoPath(t *testing.T, name string) string {
	t.Helper()
	return absPath(t, filepath.Join(repoRoot, name))
}

func absPath(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.Abs(p)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

// imagesKey runs the key script in dir with the extra environment env.
func imagesKey(t *testing.T, dir string, env ...string) string {
	t.Helper()
	cmd := exec.Command("bash", repoPath(t, imagesKeyScript)) // #nosec G204 -- the repository's own script
	cmd.Dir = dir
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s: %v\n%s", imagesKeyScript, err, out)
	}
	key := strings.TrimSpace(string(out))
	if !imagesKeyRe.MatchString(key) {
		t.Fatalf("%s printed %q, want 32 hex digits", imagesKeyScript, key)
	}
	return key
}

func keyGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"}, args...)...) // #nosec G204 -- fixed test arguments
	cmd.Dir = dir
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func keyWrite(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestIntegrationImagesKeyFollowsInputs(t *testing.T) {
	dir := t.TempDir()
	keyGit(t, dir, "init", "-q")
	files := map[string]string{
		"Dockerfile":                    "FROM golang\n",
		"go.mod":                        "module x\n",
		"go.sum":                        "",
		"main.go":                       "package main\n",
		"test/docker/swtpm/Dockerfile":  "FROM alpine\n",
		"test/integration/compose.yml":  "services: {}\n",
		"docs/guide.md":                 "guide\n",
		".changelog/unreleased/x.md":    "x\n",
		".github/workflows/ci.yml":      "on: push\n",
		"build/docker/devcontainer/a.y": "a\n",
	}
	for name, body := range files {
		keyWrite(t, dir, name, body)
	}
	keyGit(t, dir, "add", "-A")
	keyGit(t, dir, "commit", "-q", "-m", "base")
	base := imagesKey(t, dir)
	if again := imagesKey(t, dir); again != base {
		t.Fatalf("same inputs gave keys %s and %s", base, again)
	}

	// Trees no image build reads: a commit there keeps the key.
	for _, name := range []string{"docs/guide.md", ".changelog/unreleased/x.md", ".github/workflows/ci.yml"} {
		keyWrite(t, dir, name, "changed "+name+"\n")
		keyGit(t, dir, "commit", "-qam", "outside "+name)
		if got := imagesKey(t, dir); got != base {
			t.Errorf("a change to %s changed the key (%s -> %s); no image reads it", name, base, got)
		}
	}

	// Every image input: committed, uncommitted or untracked, each changes it.
	for _, name := range []string{"Dockerfile", "go.mod", "go.sum", "main.go", "test/docker/swtpm/Dockerfile", "test/integration/compose.yml", "build/docker/devcontainer/a.y"} {
		keyWrite(t, dir, name, "changed "+name+"\n")
		if got := imagesKey(t, dir); got == base {
			t.Errorf("an uncommitted change to %s kept the key %s", name, base)
		}
		keyGit(t, dir, "commit", "-qam", "input "+name)
		got := imagesKey(t, dir)
		if got == base {
			t.Errorf("a committed change to %s kept the key %s", name, base)
		}
		base = got
	}
	keyWrite(t, dir, "new/file.go", "package new\n")
	if got := imagesKey(t, dir); got == base {
		t.Error("an untracked file in a build context kept the key")
	}
	keyGit(t, dir, "add", "-A")
	keyGit(t, dir, "commit", "-qm", "new file")
	base = imagesKey(t, dir)

	// The build settings the workflow passes in.
	for _, env := range []string{"GO_BUILD_TAGS=pkcs11", "APK_INDEX_SUM=abc", "IT_IMAGE=go-xkms-ci-it:1"} {
		if got := imagesKey(t, dir, env); got == base {
			t.Errorf("%s kept the key %s", env, base)
		}
	}
}

const cacheTestRef = "ghcr.io/acme/go-xkms-ci-handoff@sha256:" + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

const cacheTestKey = "0123456789abcdef0123456789abcdef"

// handoffCache runs scripts/ci-registry.sh handoff <args> against a stub
// docker. The stub logs each call; pull fails when PULL_FAIL is set, manifest
// when MANIFEST_FAIL is, and cp writes the index content refs.
func handoffCache(t *testing.T, refs string, env []string, args ...string) (calls []string, stdout string, err error) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls.log")
	fixture := filepath.Join(dir, "refs.fixture")
	if werr := os.WriteFile(fixture, []byte(refs), 0o600); werr != nil {
		t.Fatal(werr)
	}
	stub := fmt.Sprintf(`#!/bin/sh
echo "$*" >>%q
case "$1" in
  login) cat >/dev/null ;;
  pull) [ -z "$PULL_FAIL" ] || exit 1 ;;
  create) echo cid ;;
  cp) cp %q "$3" ;;
  manifest) [ -z "$MANIFEST_FAIL" ] || exit 1 ;;
esac
exit 0
`, log, fixture)
	if werr := os.WriteFile(filepath.Join(dir, "docker"), []byte(stub), 0o755); werr != nil { // #nosec G306 -- the test's own stub must run
		t.Fatal(werr)
	}
	cmd := exec.Command("bash", append([]string{absPath(t, registryScript), "handoff"}, args...)...) // #nosec G204 -- the repository's own script
	cmd.Env = append([]string{
		"PATH=" + dir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + dir,
		"GITHUB_SERVER_URL=https://github.com",
		"GITHUB_REPOSITORY_OWNER=acme",
		"CI_REGISTRY_USER=bot",
		"CI_REGISTRY_TOKEN=token",
	}, env...)
	var out strings.Builder
	cmd.Stdout = &out
	err = cmd.Run()
	data, rerr := os.ReadFile(log)
	if rerr != nil && !os.IsNotExist(rerr) {
		t.Fatal(rerr)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n"), out.String(), err
}

func TestIntegrationImagesHandoffFindSave(t *testing.T) {
	index := "ghcr.io/acme/go-xkms-ci-handoff:images-" + cacheTestKey
	pair := "go-xkms-server=" + cacheTestRef

	calls, out, err := handoffCache(t, "", nil, "save", cacheTestKey, pair)
	if err != nil {
		t.Fatalf("save: %v", err)
	}
	if out != "" {
		t.Errorf("save printed %q on stdout, want nothing", out)
	}
	if !slices.Contains(calls, "push "+index) {
		t.Errorf("save pushed no %s: %q", index, calls)
	}

	if _, _, err := handoffCache(t, "", nil, "save", cacheTestKey, "go-xkms-server=elsewhere.example/acme/x@sha256:"+strings.Repeat("b", 64)); err == nil {
		t.Error("save took a ref outside the handoff repository")
	}
	if _, _, err := handoffCache(t, "", nil, "save", "not-a-key", pair); err == nil {
		t.Error("save took a key that is not 32 hex digits")
	}

	cases := []struct {
		name, refs string
		env        []string
		want       string
	}{
		{"hit", pair + "\n", nil, pair + "\n"},
		{"no index", pair + "\n", []string{"PULL_FAIL=1"}, ""},
		{"image gone", pair + "\n", []string{"MANIFEST_FAIL=1"}, ""},
		{"empty index", "", nil, ""},
		{"malformed index", "no-pair-here\n", nil, ""},
		{"foreign ref", "x=ghcr.io/other/repo@sha256:" + strings.Repeat("c", 64) + "\n", nil, ""},
	}
	for _, c := range cases {
		calls, out, err := handoffCache(t, c.refs, c.env, "find", cacheTestKey)
		if err != nil {
			t.Errorf("find (%s): %v; a miss must exit 0", c.name, err)
		}
		if out != c.want {
			t.Errorf("find (%s) printed %q, want %q", c.name, out, c.want)
		}
		if !slices.Contains(calls, "pull --quiet "+index) {
			t.Errorf("find (%s) never pulled %s: %q", c.name, index, calls)
		}
	}
}

// imagesCacheProblems checks the integration-images job's wiring: the key,
// the find before the build, the build and its check skipped on a hit, and
// the handoff step that hands the found refs over or publishes and saves.
func imagesCacheProblems(wf shardWorkflow) []string {
	img, ok := wf.Jobs[imagesJob]
	if !ok {
		return []string{"ci.yml: no " + imagesJob + " job"}
	}
	var problems []string
	keyed, findID := false, ""
	for _, s := range img.Steps {
		if strings.Contains(s.Run, imagesKeyScript) {
			keyed = true
		}
		if strings.Contains(s.Run, "scripts/ci-registry.sh handoff find ") {
			findID = s.ID
		}
	}
	if !keyed {
		problems = append(problems, "ci.yml: "+imagesJob+" never runs "+imagesKeyScript)
	}
	if findID == "" {
		return append(problems, "ci.yml: "+imagesJob+" has no step with an id that runs scripts/ci-registry.sh handoff find")
	}
	miss := "steps." + findID + ".outputs.refs == ''"
	found := "${{ steps." + findID + ".outputs.refs }}"
	built, checked, handed := false, false, false
	for _, s := range img.Steps {
		switch {
		case strings.Contains(s.Run, "make integration-images "):
			built = true
			if !strings.Contains(s.If, miss) {
				problems = append(problems, fmt.Sprintf("ci.yml: the make integration-images step if %q does not skip on a key hit (%s)", s.If, miss))
			}
		case strings.Contains(s.Run, "make check-run-images"):
			checked = true
			if !strings.Contains(s.If, miss) {
				problems = append(problems, fmt.Sprintf("ci.yml: the %s image check if %q runs on a key hit, when no image was built", imagesJob, s.If))
			}
		case strings.Contains(s.Run, "handoff publish"):
			handed = true
			if !strings.Contains(s.Run, "handoff save ") {
				problems = append(problems, "ci.yml: the handoff step publishes without saving the refs under the key")
			}
			bound := false
			for _, v := range s.Env {
				if strings.TrimSpace(v) == found {
					bound = true
				}
			}
			if !bound {
				problems = append(problems, "ci.yml: the handoff step env does not bind "+found+", the refs a key hit hands over")
			}
		}
	}
	if !built || !checked || !handed {
		problems = append(problems, fmt.Sprintf("ci.yml: %s lacks a step: build %v, check %v, handoff %v", imagesJob, built, checked, handed))
	}
	return problems
}

// ciYMLPending marks the gates whose ci.yml change has not landed yet: the
// lane that wrote them could not edit ci.yml (#2690, wip commit). Delete it
// with the ci.yml commit.
const ciYMLPending = "#2690: ci.yml's images cache and Integration groups follow in the next slice"

func TestIntegrationImagesReuseByKey(t *testing.T) {
	t.Skip(ciYMLPending)
	for _, p := range imagesCacheProblems(readShardWorkflow(t)) {
		t.Error(p)
	}
}

// integrationMinGroups is the Integration matrix size of #2690: more groups
// than the nine of v1.80.
const integrationMinGroups = 10

// groupSuiteProblems checks that every suite of the matrix runs in one group
// alone. integration-test-api-kill is not a suite: it clears the api stack,
// and each api group starts with it, as integration-test-api-all does.
// A suite named twice within one group runs once: one make runs a target once.
func groupSuiteProblems(mk string, wf shardWorkflow) []string {
	var problems []string
	job := wf.Jobs["integration"]
	if n := len(job.Strategy.Matrix.Include); n < integrationMinGroups {
		problems = append(problems, fmt.Sprintf("ci.yml: integration has %d groups, want at least %d (#2690)", n, integrationMinGroups))
	}
	owner := map[string]string{}
	var leaves func(s string, depth int) []string
	leaves = func(s string, depth int) []string {
		sub, _ := integrationSuites(mk, s)
		if len(sub) == 0 || depth > 8 {
			return []string{s}
		}
		var out []string
		for _, x := range sub {
			out = append(out, leaves(x, depth+1)...)
		}
		return out
	}
	for _, g := range job.Strategy.Matrix.Include {
		group := fmt.Sprint(g.Shard)
		for _, s := range strings.Fields(g.Suites) {
			for _, leaf := range leaves(s, 0) {
				if leaf == "integration-test-api-kill" {
					continue
				}
				if prev, dup := owner[leaf]; dup && prev != group {
					problems = append(problems, fmt.Sprintf("ci.yml: %s runs in integration groups %s and %s", leaf, prev, group))
					continue
				}
				owner[leaf] = group
			}
		}
	}
	return problems
}

func TestIntegrationGroupsRunEachSuiteOnce(t *testing.T) {
	t.Skip(ciYMLPending)
	for _, p := range groupSuiteProblems(readMakefile(t), readShardWorkflow(t)) {
		t.Error(p)
	}
}

func TestIntegrationImagesCacheGates_CanFail(t *testing.T) {
	wf := readShardWorkflow(t)
	img := wf.Jobs[imagesJob]
	for i := range img.Steps {
		if strings.Contains(img.Steps[i].Run, "make integration-images ") {
			img.Steps[i].If = ""
		}
	}
	wf.Jobs[imagesJob] = img
	if len(imagesCacheProblems(wf)) == 0 {
		t.Error("an images build that runs on a key hit passed the gate")
	}

	wf = readShardWorkflow(t)
	job := wf.Jobs["integration"]
	inc := job.Strategy.Matrix.Include
	dup := inc[0]
	dup.Shard = "dup"
	inc = append(inc[:len(inc):len(inc)], dup)
	job.Strategy.Matrix.Include = inc
	wf.Jobs["integration"] = job
	if len(groupSuiteProblems(readMakefile(t), wf)) == 0 {
		t.Error("a suite in two integration groups passed the gate")
	}
	job.Strategy.Matrix.Include = inc[:integrationMinGroups-1]
	wf.Jobs["integration"] = job
	if len(groupSuiteProblems(readMakefile(t), wf)) == 0 {
		t.Errorf("an integration matrix of %d groups passed the gate", integrationMinGroups-1)
	}
}
