package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Node.js and npm stay out of the published toolchain image: trivy finds
// fixed HIGH CVEs in npm's bundled packages that no node or npm bump
// clears, so the publish gate refuses the image (#2578). The CI steps that
// need Node (make build's build-xkey-local, coverage-extras' test-web) run
// in a CI-only Node image built in the job from the job's toolchain image,
// which is never pushed, published or release-scanned. The devcontainer
// keeps Node: the webauthn browser suite runs npm ci in it.

const nodeCIDockerfile = "build/docker/devcontainer/Dockerfile"

// nodeCIStage is one `FROM ... AS <name>` stage of the devcontainer
// Dockerfile: its base and its lines, comments included.
type nodeCIStage struct {
	from  string
	lines []string
}

var (
	nodeCIFromLine = regexp.MustCompile(`(?i)^FROM\s+(.+)$`)
	nodeCICopyFrom = regexp.MustCompile(`--from=(\S+)`)
	nodeCINodeWord = regexp.MustCompile(`(?i)nodejs|npm|NODE_VERSION|NPM_VERSION|NODE_SHA256|/opt/node`)
)

func readNodeCIStages(t *testing.T) map[string]*nodeCIStage {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repoRoot, nodeCIDockerfile))
	if err != nil {
		t.Fatalf("read %s: %v", nodeCIDockerfile, err)
	}
	stages := map[string]*nodeCIStage{}
	var cur *nodeCIStage
	for _, line := range strings.Split(string(data), "\n") {
		if m := nodeCIFromLine.FindStringSubmatch(strings.TrimSpace(line)); m != nil {
			var words []string
			for _, w := range strings.Fields(m[1]) {
				if !strings.HasPrefix(w, "--") {
					words = append(words, w)
				}
			}
			if len(words) == 0 {
				t.Fatalf("%s: FROM with no image: %q", nodeCIDockerfile, line)
			}
			name := ""
			if len(words) == 3 && strings.EqualFold(words[1], "AS") {
				name = words[2]
			}
			cur = &nodeCIStage{from: words[0]}
			if name != "" {
				stages[name] = cur
			}
			continue
		}
		if cur != nil {
			cur.lines = append(cur.lines, line)
		}
	}
	return stages
}

func nodeCIComment(line string) bool {
	return strings.HasPrefix(strings.TrimSpace(line), "#")
}

// nodeCIReachable returns the stages a build of target reaches: its FROM
// chain and every COPY --from stage, transitively.
func nodeCIReachable(stages map[string]*nodeCIStage, target string) []string {
	seen := map[string]bool{}
	var order []string
	var visit func(string)
	visit = func(name string) {
		st, ok := stages[name]
		if !ok || seen[name] {
			return
		}
		seen[name] = true
		order = append(order, name)
		visit(st.from)
		for _, l := range st.lines {
			if nodeCIComment(l) {
				continue
			}
			for _, m := range nodeCICopyFrom.FindAllStringSubmatch(l, -1) {
				visit(m[1])
			}
		}
	}
	visit(target)
	return order
}

func TestNodeCIToolchainStagesCarryNoNode(t *testing.T) {
	stages := readNodeCIStages(t)
	if _, ok := stages["toolchain"]; !ok {
		t.Fatalf("%s has no toolchain stage", nodeCIDockerfile)
	}
	for _, name := range nodeCIReachable(stages, "toolchain") {
		for _, l := range stages[name].lines {
			if nodeCIComment(l) {
				continue
			}
			if nodeCINodeWord.MatchString(l) {
				t.Errorf("%s stage %q, which the published toolchain image builds, carries Node or npm: %s",
					nodeCIDockerfile, name, strings.TrimSpace(l))
			}
		}
	}
}

func nodeCIStageHas(st *nodeCIStage, s string) bool {
	for _, l := range st.lines {
		if !nodeCIComment(l) && strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func TestNodeCIStages(t *testing.T) {
	stages := readNodeCIStages(t)
	node, ok := stages["node"]
	if !ok {
		t.Fatalf("%s has no node stage (it installs Node.js and npm)", nodeCIDockerfile)
	}
	for _, s := range []string{"NODE_VERSION", "npm install -g", "${NPM_SHA256}", "sha256sum -c"} {
		if !nodeCIStageHas(node, s) {
			t.Errorf("%s node stage has no %q", nodeCIDockerfile, s)
		}
	}
	ci, ok := stages["node-ci"]
	if !ok {
		t.Fatalf("%s has no node-ci stage", nodeCIDockerfile)
	}
	if ci.from != "${NODE_CI_BASE}" {
		t.Errorf("%s node-ci stage is FROM %q, want ${NODE_CI_BASE}", nodeCIDockerfile, ci.from)
	}
	for name, st := range map[string]*nodeCIStage{"node-ci": ci, "devcontainer": stages["devcontainer"]} {
		if st == nil {
			t.Errorf("%s has no %s stage", nodeCIDockerfile, name)
			continue
		}
		if !nodeCIStageHas(st, "COPY --from=node /opt/node /opt/node") {
			t.Errorf("%s %s stage does not copy /opt/node from the node stage", nodeCIDockerfile, name)
		}
	}
}

// nodeCIJoinContinued joins shell lines that end in a backslash.
func nodeCIJoinContinued(text string) []string {
	var out []string
	var b strings.Builder
	for _, l := range strings.Split(text, "\n") {
		trimmed := strings.TrimRight(l, " \t")
		if strings.HasSuffix(trimmed, `\`) {
			b.WriteString(strings.TrimSuffix(trimmed, `\`))
			b.WriteString(" ")
			continue
		}
		b.WriteString(l)
		out = append(out, b.String())
		b.Reset()
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

func nodeCIWorkflows(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	if err != nil || len(paths) == 0 {
		t.Fatalf("glob workflows: %v (%d files)", err, len(paths))
	}
	out := map[string]string{}
	for _, p := range paths {
		data, err := os.ReadFile(p)
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		out[filepath.ToSlash(strings.TrimPrefix(p, repoRoot+string(filepath.Separator)))] = string(data)
	}
	return out
}

func TestNodeCIWorkflowSteps(t *testing.T) {
	jobs := readSplitJobs(t)
	const inNode = `scripts/in-toolchain-image.sh "$NODE_CI_IMAGE"`

	// v1.86: the build job is image again (image-build retired).
	build := jobs[splitBuildJob]
	if i := stepRunning(build, "make build"); i < 0 {
		t.Errorf("%s has no step running make build", splitBuildJob)
	} else if !strings.Contains(build.Steps[i].Run, inNode) {
		t.Errorf(splitBuildJob+" runs make build outside the Node CI image: %s", build.Steps[i].Run)
	}

	cov := jobs["coverage"]
	if i := stepRunning(cov, "make coverage-extras"); i < 0 {
		t.Error("coverage has no step running make coverage-extras")
	} else {
		extras, shard := false, false
		for _, l := range nodeCIJoinContinued(cov.Steps[i].Run) {
			if strings.Contains(l, "make coverage-extras") {
				extras = true
				if !strings.Contains(l, inNode) {
					t.Errorf("coverage runs make coverage-extras outside the Node CI image: %s", strings.TrimSpace(l))
				}
			}
			if strings.Contains(l, "coverage-unit-shard") {
				shard = true
				if !strings.Contains(l, `scripts/in-toolchain-image.sh "$TOOLCHAIN_IMAGE"`) {
					t.Errorf("coverage's unit shard left the toolchain image: %s", strings.TrimSpace(l))
				}
			}
		}
		if !extras || !shard {
			t.Errorf("coverage step %q: coverage-extras line %v, coverage-unit-shard line %v", cov.Steps[i].Name, extras, shard)
		}
	}

	// No toolchain-image invocation runs a target that needs Node.
	needsNode := regexp.MustCompile(`make build(?:[\s"']|$)|make test(?:[\s"']|$)|coverage-extras|test-web|build-xkey-local`)
	for path, text := range nodeCIWorkflows(t) {
		for _, l := range nodeCIJoinContinued(text) {
			i := strings.Index(l, `in-toolchain-image.sh "$TOOLCHAIN_IMAGE"`)
			if i < 0 {
				continue
			}
			if needsNode.MatchString(l[i:]) {
				t.Errorf("%s runs a Node target in the toolchain image, which carries no Node: %s", path, strings.TrimSpace(l))
			}
		}
	}
}

func TestNodeCINeverPublished(t *testing.T) {
	texts := nodeCIWorkflows(t)
	for _, s := range []string{"scripts/ci-image-cache.sh", "scripts/ci-registry.sh"} {
		data, err := os.ReadFile(filepath.Join(repoRoot, s))
		if err != nil {
			t.Fatalf("read %s: %v", s, err)
		}
		texts[s] = string(data)
	}
	for path, text := range texts {
		for n, l := range strings.Split(text, "\n") {
			if !strings.Contains(l, "docker push") && !strings.Contains(l, "ci-registry.sh publish") && !strings.Contains(l, "handoff publish") {
				continue
			}
			if strings.Contains(l, "NODE_CI") || strings.Contains(l, "ci-node") {
				t.Errorf("%s:%d pushes or publishes the Node CI image: %s", path, n+1, strings.TrimSpace(l))
			}
		}
	}
	for _, path := range []string{
		".github/workflows/toolchain-image.yml",
		".github/workflows/scans.yml",
		".github/workflows/nightly.yml",
		".github/workflows/release.yml",
		"scripts/ci-image-cache.sh",
	} {
		text, ok := texts[path]
		if !ok {
			t.Errorf("%s: not found", path)
			continue
		}
		for _, w := range []string{"NODE_CI", "node-ci", "ci-node"} {
			if strings.Contains(text, w) {
				t.Errorf("%s mentions %q: the Node CI image is built in the job only, never published or release-scanned", path, w)
			}
		}
	}

	recipe, ok := makeRecipe(readMakefile(t), "docker-build-node-ci")
	if !ok {
		t.Fatal("Makefile has no docker-build-node-ci target")
	}
	if strings.Contains(recipe, "push") {
		t.Errorf("Makefile docker-build-node-ci pushes:\n%s", recipe)
	}
	if !strings.Contains(recipe, "--target node-ci") {
		t.Errorf("Makefile docker-build-node-ci does not build the node-ci stage:\n%s", recipe)
	}
	for _, m := range regexp.MustCompile(`--build-arg[ =]"?([A-Za-z_][A-Za-z0-9_]*)`).FindAllStringSubmatch(recipe, -1) {
		if m[1] != "GO_IMAGE" && m[1] != "NODE_CI_BASE" {
			t.Errorf("Makefile docker-build-node-ci passes --build-arg %s; only GO_IMAGE and NODE_CI_BASE (no proxy, cache or registry address)", m[1])
		}
	}
}
