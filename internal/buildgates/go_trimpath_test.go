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

	"gopkg.in/yaml.v3"
)

// Issue #2309 (DS-9612): without -trimpath cmd/go hashes the package
// directory into each action ID, so every lane and verify clone builds new
// cache keys and the shared Go build cache grows without reuse.

// globalGOFLAGS matches an unconditional (not target-specific) export of
// GOFLAGS at the start of a Makefile line.
var globalGOFLAGS = regexp.MustCompile(`(?m)^export GOFLAGS\s*(?::=|\+=|=|\?=)(.*)$`)

// firstRule matches the first Makefile rule line (target: prerequisites).
var firstRule = regexp.MustCompile(`(?m)^[A-Za-z0-9_.%/-]+\s*:(?:[^=:\n]|$)`)

func TestMakefileExportsTrimpath(t *testing.T) {
	mk := readMakefile(t)
	m := globalGOFLAGS.FindStringSubmatchIndex(mk)
	if m == nil {
		t.Fatal("Makefile has no global `export GOFLAGS` line; every go build/test target needs -trimpath (#2309)")
	}
	if !strings.Contains(mk[m[2]:m[3]], "-trimpath") {
		t.Fatalf("Makefile global GOFLAGS export lacks -trimpath: %q", mk[m[0]:m[1]])
	}
	if r := firstRule.FindStringIndex(mk); r != nil && r[0] < m[0] {
		t.Fatalf("global GOFLAGS export must precede the first rule (found rule %q first)",
			strings.SplitN(mk[r[0]:], "\n", 2)[0])
	}
}

func TestMakefileCoverageKeepsGOFLAGS(t *testing.T) {
	mk := readMakefile(t)
	re := regexp.MustCompile(`(?m)^coverage:\s*export GOFLAGS\s*:=(.*)$`)
	m := re.FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("coverage target-specific GOFLAGS line not found")
	}
	if !strings.Contains(m[1], "$(GOFLAGS)") && !strings.Contains(m[1], "-trimpath") {
		t.Fatalf("coverage GOFLAGS drops the global -trimpath: %q", m[0])
	}
}

// golangci-lint's cgocall analysis re-reads cgo files by the paths the build
// records; under -trimpath they are module-relative and it stops with "can't
// parse raw cgo file". The lint recipe must export GOFLAGS without -trimpath
// before its first golangci-lint run (builds and tests keep it).
func TestLintRecipeStripsTrimpath(t *testing.T) {
	mk := readMakefile(t)
	start := regexp.MustCompile(`(?m)^lint:[^=\n]*$`).FindStringIndex(mk)
	if start == nil {
		t.Fatal("Makefile has no lint: rule")
	}
	var recipe []string
	for _, line := range strings.Split(mk[start[1]:], "\n")[1:] {
		if !strings.HasPrefix(line, "\t") {
			break
		}
		recipe = append(recipe, line)
	}
	body := strings.Join(recipe, "\n")
	run := strings.Index(body, "$$GOLANGCI_LINT_BIN run")
	if run < 0 {
		t.Fatal("lint recipe has no `$$GOLANGCI_LINT_BIN run`")
	}
	strip := strings.Index(body, `export GOFLAGS="$(filter-out -trimpath,$(GOFLAGS))"`)
	if strip < 0 || strip > run {
		t.Fatal(`lint recipe must export GOFLAGS="$(filter-out -trimpath,$(GOFLAGS))" before golangci-lint runs (#2309)`)
	}
}

// makeLogical returns the Makefile's logical lines: each backslash-continued
// line joined to the next.
func makeLogical(mk string) []string {
	var out []string
	cur := ""
	for _, line := range strings.Split(mk, "\n") {
		if strings.HasSuffix(line, "\\") {
			cur += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		out = append(out, cur+line)
		cur = ""
	}
	return out
}

// TestDockerBuildsForwardGOFLAGS pins Codex round 2 on #2322 (Makefile:21):
// outside XKMS_NATIVE_BUILD=1, build-server and lib run through CGO_RUN and
// build-xkey through its own docker run; the exported GOFLAGS (-trimpath)
// reaches those containers only through BUILDER_MODULE_ENV.
func TestDockerBuildsForwardGOFLAGS(t *testing.T) {
	lines := makeLogical(readMakefile(t))
	var env, cgoRun string
	for _, l := range lines {
		switch {
		case regexp.MustCompile(`^BUILDER_MODULE_ENV\s*:?=`).MatchString(l):
			env = l
		case regexp.MustCompile(`^CGO_RUN\s*:?=\s*docker run`).MatchString(l):
			cgoRun = l
		}
	}
	if env == "" {
		t.Fatal("Makefile has no BUILDER_MODULE_ENV definition")
	}
	if !regexp.MustCompile(`-e GOFLAGS(\s|=|$)`).MatchString(env) {
		t.Errorf("BUILDER_MODULE_ENV does not forward GOFLAGS into the builder containers: %q", env)
	}
	if cgoRun == "" || !strings.Contains(cgoRun, "$(BUILDER_MODULE_ENV)") {
		t.Errorf("Docker-backed CGO_RUN does not pass $(BUILDER_MODULE_ENV): %q", cgoRun)
	}

	in, goBuilds := false, 0
	for _, l := range lines {
		if strings.HasPrefix(l, "build-xkey:") {
			in = true
			continue
		}
		if !in {
			continue
		}
		if !strings.HasPrefix(l, "\t") {
			break
		}
		if strings.Contains(l, "docker run") && strings.Contains(l, "go build") {
			goBuilds++
			if !strings.Contains(l, "$(BUILDER_MODULE_ENV)") {
				t.Errorf("build-xkey docker run of go build does not pass $(BUILDER_MODULE_ENV): %q", l)
			}
		}
	}
	if goBuilds == 0 {
		t.Error("build-xkey recipe has no docker run of go build")
	}
}

// TestDevcontainerHelpersForwardGOFLAGS pins Codex P2 on #2322 (Makefile:21):
// the global export does not reach commands run through `docker compose
// exec`, so run_in_devcontainer and run_with_server (integration-test-fido2,
// integration-test-pkcs11-module, ...) must forward the exported GOFLAGS into
// every exec and append them to the devcontainer's own (-mod=readonly).
func TestDevcontainerHelpersForwardGOFLAGS(t *testing.T) {
	lines := makeLogical(readMakefile(t))
	const forward = `-e XKMS_CALLER_GOFLAGS="$$GOFLAGS"`
	merge := ""
	for _, l := range lines {
		if regexp.MustCompile(`^devcontainer_goflags\s*:?=`).MatchString(l) {
			merge = l
		}
	}
	if !strings.Contains(merge, `export GOFLAGS=`) || !strings.Contains(merge, `XKMS_CALLER_GOFLAGS`) {
		t.Errorf("devcontainer_goflags does not append XKMS_CALLER_GOFLAGS to the devcontainer's GOFLAGS: %q", merge)
	}
	for _, name := range []string{"run_in_devcontainer", "run_with_server"} {
		in, execs := false, 0
		for _, l := range lines {
			if l == "define "+name {
				in = true
				continue
			}
			if !in {
				continue
			}
			if l == "endef" {
				break
			}
			parts := strings.Split(l, "$(DOCKER_COMPOSE) exec")
			for _, p := range parts[1:] {
				execs++
				dev := strings.Index(p, " devcontainer ")
				if dev < 0 || !strings.Contains(p[:dev], forward) {
					t.Errorf("%s: compose exec does not forward GOFLAGS (%s): %q", name, forward, p)
				}
				if !strings.Contains(p, "$(devcontainer_goflags)") {
					t.Errorf("%s: compose exec command does not apply $(devcontainer_goflags): %q", name, p)
				}
			}
		}
		if execs == 0 {
			t.Errorf("%s has no $(DOCKER_COMPOSE) exec", name)
		}
	}
}

// TestDevcontainerGOFLAGSKeepsTheCdChain runs $(devcontainer_goflags) as the
// compose exec helpers expand it: a failed `cd <repo>` must stop the command
// (Codex P1 on #2322: a trailing `;` ran it in another directory), and a
// successful one runs it with the caller's flags appended.
func TestDevcontainerGOFLAGSKeepsTheCdChain(t *testing.T) {
	dir := t.TempDir()
	mk := filepath.Join(dir, "probe.mk")
	// env -i: the command sees only the devcontainer's own GOFLAGS and the
	// forwarded XKMS_CALLER_GOFLAGS, as in a compose exec, never the
	// GOFLAGS the Makefile exports on the host side.
	probe := "devcontainer-goflags-probe:\n\t@env -i PATH=\"$$PATH\" $(PROBE_ENV) bash -c \"cd $(PROBE_DIR) && $(devcontainer_goflags) echo ran \\$$GOFLAGS\"\n"
	if err := os.WriteFile(mk, []byte(probe), 0o644); err != nil {
		t.Fatal(err)
	}
	const caller = "XKMS_CALLER_GOFLAGS='-trimpath -tags=probecaller'"
	run := func(cdTo, env string) (string, error) {
		cmd := exec.Command("make", "-s", "--no-print-directory", "-f", "Makefile", "-f", mk,
			"devcontainer-goflags-probe", "PROBE_DIR="+cdTo, "PROBE_ENV="+env) // #nosec G204 -- a fixed probe target and test paths
		cmd.Dir = repoRoot
		var stderr strings.Builder
		cmd.Stderr = &stderr // Makefile parse-time noise stays out of the compared value
		out, err := cmd.Output()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, stderr.String())
		}
		return strings.TrimSpace(string(out)), err
	}
	out, err := run(filepath.Join(dir, "missing-repo"), "GOFLAGS=-mod=readonly "+caller)
	if err == nil || strings.Contains(out, "ran") {
		t.Errorf("a failed cd still ran the command (err %v): %q", err, out)
	}
	for _, tc := range []struct{ env, want string }{
		{"GOFLAGS=-mod=readonly " + caller, "ran -mod=readonly -trimpath -tags=probecaller"},
		{caller, "ran -trimpath -tags=probecaller"},
	} {
		out, err := run(dir, tc.env)
		if err != nil || out != tc.want {
			t.Errorf("env %s: got %q (err %v), want the devcontainer's GOFLAGS with the caller's appended: %q", tc.env, out, err, tc.want)
			continue
		}
		for _, flag := range strings.Fields(tc.want)[1:] {
			if n := strings.Count(" "+out+" ", " "+flag+" "); n != 1 {
				t.Errorf("env %s: flag %s appears %d times in %q, want once", tc.env, flag, n, out)
			}
		}
	}
}

// TestAPIComposeForwardsGOFLAGS: every service the Makefile runs through
// $(API_COMPOSE) run (the API integration suites, integration-test-api-ssh
// among them) builds and tests with the caller's GOFLAGS, -trimpath
// included, on top of the image's -buildvcs=false (Codex P1 on #2322).
func TestAPIComposeForwardsGOFLAGS(t *testing.T) {
	services := map[string]bool{}
	for _, m := range regexp.MustCompile(`\$\(API_COMPOSE\) run (?:--rm )?([a-z0-9-]+)`).FindAllStringSubmatch(readMakefile(t), -1) {
		services[m[1]] = true
	}
	if !services["integration-tests"] {
		t.Fatalf("no $(API_COMPOSE) run of integration-tests in the Makefile: %v", services)
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "test", "integration", "api", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Environment []string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		t.Fatalf("parse api compose: %v", err)
	}
	for svc := range services {
		goflags := ""
		for _, e := range compose.Services[svc].Environment {
			if v, ok := strings.CutPrefix(e, "GOFLAGS="); ok {
				goflags = v
			}
		}
		// Compose interpolates ${GOFLAGS:-} from the Makefile's exported GOFLAGS.
		got := strings.Fields(strings.ReplaceAll(goflags, "${GOFLAGS:-}", "-mod=readonly -trimpath"))
		for _, want := range []string{"-buildvcs=false", "-trimpath", "-mod=readonly"} {
			if !slices.Contains(got, want) {
				t.Errorf("service %s: GOFLAGS %q does not carry %s with the caller's flags forwarded", svc, goflags, want)
			}
		}
	}
}

// TestSuiteImageGOFLAGSTrimpath: the compose `test` services built from
// Dockerfile.suite run go test themselves, outside the Makefile's exported
// GOFLAGS, so the image sets -trimpath and no suite service replaces GOFLAGS
// with a value that drops it (Codex #2322).
func TestSuiteImageGOFLAGSTrimpath(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "test/integration/Dockerfile.suite"))
	if err != nil {
		t.Fatal(err)
	}
	env := regexp.MustCompile(`(?m)^ENV GOFLAGS=(.*)$`).FindAllStringSubmatch(string(data), -1)
	if len(env) != 1 || !slices.Contains(strings.Fields(strings.Trim(env[0][1], `"`)), "-trimpath") {
		t.Errorf("Dockerfile.suite: want one ENV GOFLAGS line carrying -trimpath, got %q", env)
	}
	users := 0
	setsGOFLAGS := regexp.MustCompile(`\bGOFLAGS\s*[=:]`)
	err = filepath.WalkDir(filepath.Join(repoRoot, "test/integration"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") && !strings.HasSuffix(p, ".yaml") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), "Dockerfile.suite") {
			return err
		}
		users++
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") || !setsGOFLAGS.MatchString(line) {
				continue
			}
			if !strings.Contains(line, "-trimpath") && !strings.Contains(line, "${GOFLAGS") {
				t.Errorf("%s:%d sets GOFLAGS without -trimpath or the caller's GOFLAGS: %q", p, i+1, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if users == 0 {
		t.Fatal("no compose file under test/integration builds Dockerfile.suite; the walk is stale")
	}
}

// TestDevcontainerGoExecsForwardGOFLAGS: every devcontainer compose exec
// that runs Go (as integration-test-xkey-ssh does) forwards the caller's
// GOFLAGS and applies $(devcontainer_goflags), not only the shared helpers.
func TestDevcontainerGoExecsForwardGOFLAGS(t *testing.T) {
	const forward = `-e XKMS_CALLER_GOFLAGS="$$GOFLAGS"`
	runsGo := regexp.MustCompile(`(\$\(GO\)|\bgo) (test|build|run)\b`)
	checked := 0
	for _, l := range makeLogical(readMakefile(t)) {
		parts := strings.Split(l, "$(DOCKER_COMPOSE) exec")
		for _, p := range parts[1:] {
			dev := strings.Index(p, " devcontainer ")
			if dev < 0 || !runsGo.MatchString(p[dev:]) {
				continue
			}
			checked++
			if !strings.Contains(p[:dev], forward) || !strings.Contains(p, "$(devcontainer_goflags)") {
				t.Errorf("devcontainer exec runs Go without forwarding GOFLAGS (%s and $(devcontainer_goflags)): %q", forward, p)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no devcontainer compose exec runs Go; the pattern is stale")
	}
}

func TestCIWorkflowGOFLAGSTrimpath(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	re := regexp.MustCompile(`(?m)^\s+GOFLAGS:\s*([^#\n]*)`)
	all := re.FindAllStringSubmatch(string(data), -1)
	if len(all) == 0 {
		t.Fatal("ci.yml has no GOFLAGS env lines")
	}
	for _, m := range all {
		if !strings.Contains(m[1], "-trimpath") {
			t.Errorf("ci.yml GOFLAGS env lacks -trimpath: %q", strings.TrimSpace(m[0]))
		}
	}
}

// ciJobBlock returns the text of the top-level job id in ci.yml, from its
// "  id:" line up to the next two-space-indented key.
func ciJobBlock(t *testing.T, ci, id string) string {
	t.Helper()
	start := regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(id) + `:\s*$`).FindStringIndex(ci)
	if start == nil {
		t.Fatalf("ci.yml has no job %q", id)
	}
	rest := ci[start[1]:]
	if end := regexp.MustCompile(`(?m)^  \S`).FindStringIndex(rest); end != nil {
		rest = rest[:end[0]]
	}
	return rest
}

// TestCIFullTierOnBuildFiles pins ruling 1041(4): a PR that changes a
// Makefile, a go.mod/go.sum or ci.yml (a build-flag change) runs the full
// matrix without the ci:full label.
func TestCIFullTierOnBuildFiles(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	ci := string(data)

	m := regexp.MustCompile(`(?m)^\s+FULL_TIER_PATTERN:\s*'([^']*)'`).FindStringSubmatch(ci)
	if m == nil {
		t.Fatal("ci.yml env lacks FULL_TIER_PATTERN")
	}
	pat, err := regexp.Compile(m[1])
	if err != nil {
		t.Fatalf("FULL_TIER_PATTERN %q: %v", m[1], err)
	}
	for _, p := range []string{"Makefile", "go.mod", "go.sum", "sdk/go/go.mod", "xkey/go.sum", ".github/workflows/ci.yml"} {
		if !pat.MatchString(p) {
			t.Errorf("FULL_TIER_PATTERN does not select %s", p)
		}
	}
	for _, p := range []string{"pkg/xkms/errors.go", "docs/SPEC.md"} {
		if pat.MatchString(p) {
			t.Errorf("FULL_TIER_PATTERN selects %s", p)
		}
	}

	ifRe := regexp.MustCompile(`(?m)^    if:\s*(.*)$`)
	needsRe := regexp.MustCompile(`(?m)^    needs:\s*(.*)$`)
	fullJobs := []string{"integration-images", "integration", "nested-module-test", "build-raft", "hsm-device", "race", "tpm2-simulator", "enclaveprovider-swtpm", "xkey-coverage"}
	listed := map[string]bool{}
	for _, id := range fullJobs {
		listed[id] = true
	}
	// Every job whose if: reads full_paths is in the list above (and in the
	// changelog's job list), so a new full-tier job cannot go unnamed.
	for _, m := range regexp.MustCompile(`(?m)^  ([a-z0-9-]+):\s*$`).FindAllStringSubmatch(ci, -1) {
		cond := ifRe.FindStringSubmatch(ciJobBlock(t, ci, m[1]))
		if cond != nil && strings.Contains(cond[1], "needs.preflight.outputs.full_paths") && !listed[m[1]] {
			t.Errorf("job %s selects on full_paths but is not in the full-tier job list", m[1])
		}
	}
	for _, id := range fullJobs {
		block := ciJobBlock(t, ci, id)
		cond := ifRe.FindStringSubmatch(block)
		if cond == nil || !strings.Contains(cond[1], "needs.preflight.outputs.full_paths == 'true'") {
			t.Errorf("job %s if: does not select on full_paths", id)
		}
		needs := needsRe.FindStringSubmatch(block)
		if needs == nil || !strings.Contains(needs[1], "preflight") {
			t.Errorf("job %s does not need preflight", id)
		}
	}

	gate := regexp.MustCompile(`(?m)^\s+FULL_TIER:\s*(.*)$`).FindStringSubmatch(ci)
	if gate == nil || !strings.Contains(gate[1], "needs.preflight.outputs.full_paths == 'true'") {
		t.Error("CI Gate FULL_TIER does not read full_paths")
	}
}

// TestCIFullTierFailsClosed pins Codex round 2 on #2322: on a pull_request
// the preflight diff step starts with full_paths=true and sets it false only
// after the git diff succeeded and no changed file matched FULL_TIER_PATTERN,
// so a failed diff (missing merge base, unavailable commit) runs the full tier.
func TestCIFullTierFailsClosed(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	ci := string(data)
	start := strings.Index(ci, "        id: diff\n")
	if start < 0 {
		t.Fatal("ci.yml lacks the preflight diff step")
	}
	end := strings.Index(ci[start:], ">> \"$GITHUB_OUTPUT\"")
	if end < 0 {
		t.Fatal("diff step does not write GITHUB_OUTPUT")
	}
	step := ci[start : start+end]

	diffAt := strings.Index(step, "if files=$(git diff ")
	if diffAt < 0 {
		t.Fatal("diff step lacks the guarded git diff")
	}
	before, after := step[:diffAt], step[diffAt:]

	prRe := regexp.MustCompile(`if \[ "\$EVENT" = pull_request \][^\n]*; then\n\s+full_paths=true\n`)
	if !prRe.MatchString(before) {
		t.Error("diff step does not set full_paths=true on a pull_request before the git diff")
	}
	clearRe := regexp.MustCompile(`if ! printf '%s\\n' "\$files" \| grep -qE "\$FULL_TIER_PATTERN"; then\n\s+full_paths=false\n`)
	if !clearRe.MatchString(after) {
		t.Error("diff step does not clear full_paths only when the diff found no FULL_TIER_PATTERN file")
	}
	if strings.Count(after, "full_paths=false") != 1 {
		t.Error("diff step sets full_paths=false outside the successful-diff no-match branch")
	}
	if strings.Contains(after, "full_paths=true") {
		t.Error("diff step still sets full_paths=true after the git diff (fail open)")
	}

	// The clear's enclosing conditions, not only its text (review of #2322):
	// it runs on an unlabelled same-repository pull request, in a block of
	// its own, never inside a CI_FULL_TIER = true (ci:full) block, and the
	// fork case keeps the ci:full label as its gate (ruling 1041(4)).
	clearAt := diffAt + strings.Index(after, "full_paths=false")
	outer := shellEnclosingIfs(step[:clearAt])
	if len(outer) == 0 {
		t.Fatal("full_paths=false is not inside any if block")
	}
	for _, c := range outer {
		if strings.Contains(c, `"$CI_FULL_TIER" = true`) {
			t.Errorf("full_paths is cleared inside a CI_FULL_TIER = true block: %s", c)
		}
		if strings.Contains(c, "MERGE_QUEUE") {
			t.Errorf("full_paths is cleared inside the merge-queue scope block: %s", c)
		}
	}
	top := outer[0]
	for _, want := range []string{`"$EVENT" = pull_request`, `"$CI_FULL_TIER" != true`, `"$HEAD_REPO" = "$BASE_REPO"`} {
		if !strings.Contains(top, want) {
			t.Errorf("the block clearing full_paths does not test %s: %s", want, top)
		}
	}
	if !regexp.MustCompile(`(?m)^\s+full_paths=true\n`).MatchString(step[strings.Index(step, top):clearAt]) {
		t.Error("the block clearing full_paths does not first set it true")
	}
	for _, env := range []string{
		"HEAD_REPO: ${{ github.event.pull_request.head.repo.full_name }}",
		"BASE_REPO: ${{ github.repository }}",
	} {
		if !strings.Contains(step, env) {
			t.Errorf("diff step env lacks %q", env)
		}
	}
}

// shellEnclosingIfs returns the `if` lines that are open at the end of
// script, outermost first, by matching each `if` with the `fi` at its
// indentation.
func shellEnclosingIfs(script string) []string {
	type open struct {
		indent int
		line   string
	}
	var stack []open
	for _, line := range strings.Split(script, "\n") {
		trimmed := strings.TrimLeft(line, " ")
		indent := len(line) - len(trimmed)
		switch {
		case strings.HasPrefix(trimmed, "if "):
			stack = append(stack, open{indent, trimmed})
		case trimmed == "fi":
			for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
				top := stack[len(stack)-1]
				stack = stack[:len(stack)-1]
				if top.indent == indent {
					break
				}
			}
		}
	}
	out := make([]string, len(stack))
	for i, o := range stack {
		out[i] = o.line
	}
	return out
}
