package buildgates

// #2299 (Tenant Agent ruling 981, DS-9518): a same-repo pull request whose
// toolchain hash has no `<hash>-main` on GHCR builds the CI images once, on
// the self-hosted docker pool, and pushes them to the in-network registry
// named by the CI_IMAGE_REGISTRY secret; consumer jobs pull that image by
// digest and never build their own. Every Dockerfile apt-get runs under
// `timeout 300`, and every "Take the toolchain image" step is bounded at
// 30 minutes, so a hung apt cache fetch fails the job instead of holding it
// for hours (PR #2183, run 44546824321).

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	ciWorkflowFile  = ".github/workflows/ci.yml"
	poolRegistrySh  = "scripts/ci-registry.sh"
	aptTimeoutGuard = "timeout 300 "
	takeToolchain   = "- name: Take the toolchain image"
	poolSecretEnv   = "CI_IMAGE_REGISTRY: ${{ secrets.CI_IMAGE_REGISTRY }}"
	sameRepoPR      = "github.event.pull_request.head.repo.full_name == github.repository"
	poolRunnerLabel = `"bigdisk-docker"`
	// notDependabot keeps a Dependabot run off the pool path: Dependabot runs
	// read no repository Actions secret, so CI_IMAGE_REGISTRY is empty there
	// (#2302 Codex round 2 P1).
	notDependabot = "github.actor != 'dependabot[bot]'"
)

// TestDependabotPRsKeepTheSecretFreePath: a same-repo Dependabot pull
// request never takes the pool path (CI_POOL false, ci-images off the
// self-hosted pool), so it keeps the resolve or local-build fallback that
// needs no secret.
// v1.86 (ci-template v1.85 handover): ci-images and its pool registry
// build/use steps are retired. Preflight resolves the toolchain digest, the
// hosted-only toolchain job builds once on a miss and hands the image over
// as an artifact, and every consumer pulls it in its tcache step, falling
// back to a build that refuses a handed-over image on a hosted runner. A
// pool runner builds from its host's cache (ruling 862). The pool registry
// secret is read only by the mask steps, and only off GitHub-hosted runners.
const (
	poolTcacheStep    = "- name: Pull the toolchain image from the registry cache"
	poolFallbackBuild = "- name: Build the toolchain image"
	poolRegistryRef   = "secrets.CI_IMAGE_REGISTRY"
	poolSecretGuarded = "CI_IMAGE_REGISTRY: ${{ runner.environment != 'github-hosted' && secrets.CI_IMAGE_REGISTRY || '' }}"
	poolImageTarGate  = "needs.toolchain.outputs.artifact != '' && runner.environment == 'github-hosted'"
	poolHandedOverEnv = "HANDED_OVER: ${{ needs.preflight.outputs.toolchain_ref || needs.toolchain.outputs.artifact }}"
)

// poolHandoverRefusal is the fallback build's refusal to build a second copy
// of a handed-over image on a GitHub-hosted runner.
var poolHandoverRefusal = regexp.MustCompile(`if \[ -n "\$HANDED_OVER" \] && \[ "\$RUNNER_ENVIRONMENT" = github-hosted \]; then\s+echo "::error::[^"\n]*"\s+exit 1`)

// tcacheJobs returns the jobs that pull the toolchain image.
func tcacheJobs(src string) []string {
	var out []string
	for _, name := range workflowJobs(src) {
		if len(stepBlocks(jobBlock(src, name), poolTcacheStep)) > 0 {
			out = append(out, name)
		}
	}
	return out
}

// buildToolchainLines counts the non-comment lines that run make
// docker-build-toolchain.
func buildToolchainLines(src string) int {
	n := 0
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.Contains(trim, "make docker-build-toolchain") || strings.Contains(trim, "make --no-print-directory docker-build-toolchain") {
			n++
		}
	}
	return n
}

func TestDependabotPRsKeepTheSecretFreePath(t *testing.T) {
	src := readWorkflow(t)
	poolLine := regexp.MustCompile(`(?m)^  CI_POOL: [^\n]*$`).FindString(src)
	if poolLine == "" {
		t.Fatal("workflow env has no CI_POOL")
	}
	if !strings.Contains(poolLine, sameRepoPR) || !strings.Contains(poolLine, notDependabot) {
		t.Errorf("CI_POOL does not exclude Dependabot runs: %s", poolLine)
	}
	// v1.86: the one toolchain build runs on a GitHub-hosted runner, and the
	// pool registry secret is empty there, so a Dependabot run (hosted)
	// never needs a secret it does not receive.
	job := jobBlock(src, "toolchain")
	if job == "" {
		t.Fatal("no toolchain job")
	}
	runsOn := regexp.MustCompile(`(?m)^    runs-on: ([^#\n]*)`).FindStringSubmatch(job)
	if runsOn == nil || strings.TrimSpace(runsOn[1]) != "ubuntu-latest" {
		t.Errorf("the toolchain job does not run on ubuntu-latest: %q", runsOn)
	}
	readers := 0
	for n, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") || !strings.Contains(trim, poolRegistryRef) {
			continue
		}
		readers++
		if !strings.HasPrefix(trim, poolSecretGuarded) {
			t.Errorf("%s:%d reads the pool registry secret on a GitHub-hosted runner too: %s", ciWorkflowFile, n+1, trim)
		}
	}
	if readers == 0 {
		t.Error("no step reads secrets.CI_IMAGE_REGISTRY; the walk missed them")
	}
}

// aptGetWord finds apt-get as a command word (not apt-get-something).
var aptGetWord = regexp.MustCompile(`(^|[^A-Za-z0-9_/-])apt-get([^A-Za-z0-9_-]|$)`)

// dockerfileInstructions returns the logical instructions of a Dockerfile:
// comment lines dropped, backslash continuations joined.
func dockerfileInstructions(src string) []string {
	var out []string
	var cur strings.Builder
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasSuffix(trim, "\\") {
			cur.WriteString(strings.TrimSuffix(trim, "\\"))
			cur.WriteString(" ")
			continue
		}
		cur.WriteString(trim)
		if s := strings.TrimSpace(cur.String()); s != "" {
			out = append(out, s)
		}
		cur.Reset()
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		out = append(out, s)
	}
	return out
}

// aptUnpackAfterDownload precedes the one apt-get that runs unbounded: aptx's
// unpack of the archives the bounded -d call just downloaded. Under timeout
// a kill mid-install leaves dpkg running, and the retry fails on its lock
// (#2690); the unpack fetches nothing, so it needs no bound.
const aptUnpackAfterDownload = `timeout 300 apt-get $p -d "$@" && `

// aptTimeout300Problems lists every apt-get call in a RUN instruction that is
// not preceded by `timeout 300`, save aptx's unpack after its download.
func aptTimeout300Problems(name, src string) []string {
	var problems []string
	for _, ins := range dockerfileInstructions(src) {
		if !strings.HasPrefix(strings.ToUpper(ins), "RUN ") {
			continue
		}
		for _, loc := range aptGetWord.FindAllStringIndex(ins, -1) {
			start := loc[0]
			if ins[start] != 'a' {
				start++
			}
			guarded := strings.HasSuffix(ins[:start], aptTimeoutGuard) ||
				(strings.HasSuffix(ins[:start], aptUnpackAfterDownload) && strings.HasPrefix(ins[start:], `apt-get $p "$@";`))
			if !guarded {
				end := min(len(ins), start+60)
				problems = append(problems, name+": apt-get without `timeout 300`: "+ins[max(0, start-20):end])
			}
		}
	}
	return problems
}

func isDockerfile(base string) bool {
	return strings.HasPrefix(base, "Dockerfile") || strings.HasSuffix(base, ".Dockerfile")
}

func TestDockerfileAptGetRunsUnderTimeout(t *testing.T) {
	root, err := filepath.Abs(cachesRoot)
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	var problems []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if !isDockerfile(d.Name()) {
			return nil
		}
		src, err := os.ReadFile(path) // #nosec G304 -- the repository's own Dockerfiles
		if err != nil {
			return err
		}
		if !aptGetWord.Match(src) {
			return nil
		}
		seen++
		rel, _ := filepath.Rel(root, path)
		problems = append(problems, aptTimeout300Problems(rel, string(src))...)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// 21 after xkey's removal: its Dockerfiles moved to go-xkey.
	if seen < 21 {
		t.Fatalf("found %d Dockerfiles calling apt-get; the walk missed the repository's", seen)
	}
	for _, p := range problems {
		t.Error(p)
	}
}

func TestAptTimeoutCheckCatchesARegression(t *testing.T) {
	good := "FROM debian\nRUN p=\"-o A=1\"; \\\n    timeout 300 apt-get $p update && timeout 300 apt-get $p install -y x\n# apt-get in a comment\n"
	if p := aptTimeout300Problems("good", good); len(p) != 0 {
		t.Fatalf("bounded apt-get flagged: %v", p)
	}
	bad := "FROM debian\nRUN timeout 300 apt-get update && \\\n    apt-get install -y x\n"
	if p := aptTimeout300Problems("bad", bad); len(p) != 1 {
		t.Fatalf("unbounded apt-get not flagged once: %v", p)
	}
	// #2690: aptx's unpack after its bounded download runs unbounded; an
	// unbounded install that downloaded nothing first is still flagged.
	if p := aptTimeout300Problems("aptx", "FROM debian\nRUN "+aptFallbackDef+"; aptx update\n"); len(p) != 0 {
		t.Fatalf("aptx's unpack after its download flagged: %v", p)
	}
	unbounded := "FROM debian\nRUN timeout 300 apt-get $p -d install -y x && apt-get $p install -y x; apt-get $p \"$@\";\n"
	if p := aptTimeout300Problems("unbounded", unbounded); len(p) != 2 {
		t.Fatalf("unbounded installs not flagged twice: %v", p)
	}
}

func readWorkflow(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join(cachesRoot, ciWorkflowFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(src)
}

// stepBlocks returns the YAML text of every step whose `- name:` line is
// header, up to the next step at the same indentation or a shallower line.
func stepBlocks(src, header string) []string {
	lines := strings.Split(src, "\n")
	var out []string
	for i, line := range lines {
		if strings.TrimSpace(line) != header {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		block := []string{line}
		for _, next := range lines[i+1:] {
			if strings.TrimSpace(next) == "" {
				block = append(block, next)
				continue
			}
			ni := len(next) - len(strings.TrimLeft(next, " "))
			if ni <= indent {
				break
			}
			block = append(block, next)
		}
		out = append(out, strings.Join(block, "\n"))
	}
	return out
}

// jobBlock returns the text of a top-level job (two-space indent).
func jobBlock(src, job string) string {
	lines := strings.Split(src, "\n")
	for i, line := range lines {
		if line != "  "+job+":" {
			continue
		}
		block := []string{line}
		for _, next := range lines[i+1:] {
			if len(next) > 2 && next[:2] == "  " && next[2] != ' ' && next[2] != '#' {
				break
			}
			block = append(block, next)
		}
		return strings.Join(block, "\n")
	}
	return ""
}

func TestTakeToolchainStepsAreBoundedAndPoolAware(t *testing.T) {
	src := readWorkflow(t)
	jobTimeout := regexp.MustCompile(`(?m)^    timeout-minutes: [0-9]+`)
	found := 0
	for _, name := range tcacheJobs(src) {
		block := jobBlock(src, name)
		if !jobTimeout.MatchString(block) {
			t.Errorf("job %s pulls the toolchain image without a job timeout-minutes", name)
		}
		for _, s := range stepBlocks(block, poolTcacheStep) {
			found++
			if !strings.Contains(s, "IMAGE_REF: ${{ needs.preflight.outputs.toolchain_ref }}") {
				t.Errorf("job %s: %q does not take preflight's toolchain_ref", name, poolTcacheStep)
			}
			// Pool-aware: the hand-over artifact is read on a hosted runner
			// only (ruling 862: no artifact over the WAN).
			if !strings.Contains(stepExpr(s, "IMAGE_TAR:"), poolImageTarGate) {
				t.Errorf("job %s: %q may take the hand-over artifact on a pool runner (IMAGE_TAR lacks %s)", name, poolTcacheStep, poolImageTarGate)
			}
			if strings.Contains(s, poolRegistryRef) {
				t.Errorf("job %s: %q reads the pool registry secret", name, poolTcacheStep)
			}
		}
	}
	if found < 5 {
		t.Fatalf("found %d %q steps", found, poolTcacheStep)
	}
}

// TestAlwaysHostedConsumersTakeTheHostedToolchainRef: a job that runs on
// ubuntu-latest on github.com whatever preflight picks (lint, image-build,
// coverage-total) may run while the pool handoff ran for the other
// consumers, so ci-images' toolchain_ref can be a LAN-only pool reference
// that ci-registry.sh refuses on a hosted runner. Its take step must swap
// in hosted_toolchain_ref on a hosted runner (PR #2392's coverage total
// failed on exactly this).
func TestAlwaysHostedConsumersTakeTheHostedToolchainRef(t *testing.T) {
	src := readWorkflow(t)
	found := 0
	for _, name := range tcacheJobs(src) {
		for _, s := range stepBlocks(jobBlock(src, name), poolFallbackBuild) {
			found++
			if !strings.Contains(s, poolHandedOverEnv) {
				t.Errorf("job %s: %q does not read the handed-over reference (%s)", name, poolFallbackBuild, poolHandedOverEnv)
			}
			if !poolHandoverRefusal.MatchString(s) {
				t.Errorf("job %s: %q builds a second copy on a hosted runner instead of taking the handed-over image", name, poolFallbackBuild)
			}
		}
	}
	if found < 3 {
		t.Fatalf("found %d fallback build steps in toolchain consumers, want at least 3", found)
	}
}

// workflowJobs returns the names of the jobs under ci.yml's top-level jobs:.
func workflowJobs(src string) []string {
	var out []string
	in := false
	for _, line := range strings.Split(src, "\n") {
		if line == "jobs:" {
			in = true
			continue
		}
		if !in {
			continue
		}
		if len(line) > 0 && line[0] != ' ' && line[0] != '#' {
			break
		}
		if m := regexp.MustCompile(`^  ([A-Za-z0-9_-]+):\s*$`).FindStringSubmatch(line); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

// jobNeeds returns the jobs a job block lists under needs:, inline or as a list.
func jobNeeds(block string) []string {
	lines := strings.Split(block, "\n")
	for i, line := range lines {
		rest, ok := strings.CutPrefix(line, "    needs:")
		if !ok {
			continue
		}
		rest, _, _ = strings.Cut(rest, "#")
		rest = strings.TrimSpace(rest)
		if rest != "" {
			rest = strings.Trim(rest, "[]")
			var out []string
			for _, n := range strings.Split(rest, ",") {
				out = append(out, strings.TrimSpace(n))
			}
			return out
		}
		var out []string
		for _, next := range lines[i+1:] {
			item, ok := strings.CutPrefix(next, "      - ")
			if !ok {
				break
			}
			item, _, _ = strings.Cut(item, "#")
			out = append(out, strings.TrimSpace(item))
		}
		return out
	}
	return nil
}

// TestToolchainConsumersNeedCIImagesAndTakeItBounded: every job that runs
// `scripts/ci-registry.sh use` (the coverage jobs included) needs ci-images,
// whose output is the reference it takes, and runs it only in a "Take the
// toolchain image" step, which the test above holds to timeout-minutes: 30
// and the pool registry secret. A consumer step under another name, or a job
// without needs: ci-images, would wait unbounded or build on its own runner.
func TestToolchainConsumersNeedCIImagesAndTakeItBounded(t *testing.T) {
	src := readWorkflow(t)
	pullLine := regexp.MustCompile(`(?m)^[^#\n]*scripts/ci-image-cache\.sh pull`)
	consumers := 0
	for _, job := range workflowJobs(src) {
		block := jobBlock(src, job)
		uses := len(pullLine.FindAllString(block, -1))
		if uses == 0 {
			continue
		}
		consumers++
		for _, want := range []string{"preflight", "toolchain"} {
			if !slices.Contains(jobNeeds(block), want) {
				t.Errorf("job %s pulls the toolchain image but does not need %s (needs %v)", job, want, jobNeeds(block))
			}
		}
		taken := 0
		for _, s := range stepBlocks(block, poolTcacheStep) {
			taken += len(pullLine.FindAllString(s, -1))
		}
		if taken != uses {
			t.Errorf("job %s runs ci-image-cache.sh pull %d times, %d of them in a %q step", job, uses, taken, poolTcacheStep)
		}
	}
	if consumers < 5 {
		t.Fatalf("found %d jobs that run ci-image-cache.sh pull", consumers)
	}
}

func TestCIImagesBuildsOnceOnThePoolForSameRepoPRs(t *testing.T) {
	src := readWorkflow(t)
	if !regexp.MustCompile(`(?m)^  CI_POOL: \$\{\{[^\n]*` + regexp.QuoteMeta(sameRepoPR) + `[^\n]*\}\}$`).MatchString(src) {
		t.Errorf("workflow env has no CI_POOL for same-repo pull requests")
	}
	job := jobBlock(src, "toolchain")
	if job == "" {
		t.Fatal("no toolchain job")
	}
	for _, want := range []string{"artifact: ${{ steps.save.outputs.artifact }}", "id: ${{ steps.save.outputs.id }}"} {
		if !strings.Contains(job, want) {
			t.Errorf("the toolchain job does not output %q", want)
		}
	}
	if n := buildToolchainLines(job); n != 1 {
		t.Errorf("the toolchain job runs make docker-build-toolchain %d times, want 1", n)
	}
	// Every other build is a consumer's fallback, which refuses to build a
	// second copy of a handed-over image on a hosted runner.
	fallbacks := 0
	for _, name := range tcacheJobs(src) {
		for _, s := range stepBlocks(jobBlock(src, name), poolFallbackBuild) {
			n := buildToolchainLines(s)
			if n > 0 && !poolHandoverRefusal.MatchString(s) {
				t.Errorf("job %s: %q builds without the hand-over refusal", name, poolFallbackBuild)
			}
			fallbacks += n
		}
	}
	if total := buildToolchainLines(src); total != 1+fallbacks {
		t.Errorf("%s runs make docker-build-toolchain %d times; only the toolchain job (1) and the consumers' fallbacks (%d) may", ciWorkflowFile, total, fallbacks)
	}
}

// TestPoolToolchainHandoffReachesOnlyPoolConsumers: the pool registry is on
// the LAN, so a pool reference handed to a GitHub-hosted consumer fails its
// pull (#2302 Codex round 3 P1). The pool step runs only when preflight put
// every consumer on the pool; otherwise toolchain_ref falls through to the
// resolved reference (a digest or "", the consumer-local build).
func TestPoolToolchainHandoffReachesOnlyPoolConsumers(t *testing.T) {
	src := readWorkflow(t)
	job := jobBlock(src, "toolchain")
	if job == "" {
		t.Fatal("no toolchain job")
	}
	if !slices.Contains(jobNeeds(job), "preflight") {
		t.Errorf("toolchain does not need preflight, so it cannot see the runner selection (needs %v)", jobNeeds(job))
	}
	jobIf := stepExpr(job, "if:")
	for _, want := range []string{
		"needs.preflight.outputs.verdict == 'run'",
		"needs.preflight.outputs.toolchain_hit == 'false'",
		"!contains(needs.preflight.outputs.runner_docker, 'self-hosted')",
	} {
		if !strings.Contains(jobIf, want) {
			t.Errorf("the toolchain job's if: lacks %s: %s", want, jobIf)
		}
	}
	// The artifact reaches hosted consumers only; a pool consumer builds
	// from its host's cache.
	consumers := 0
	for _, name := range tcacheJobs(src) {
		consumers++
		for _, s := range stepBlocks(jobBlock(src, name), poolTcacheStep) {
			if tar := stepExpr(s, "IMAGE_TAR:"); !strings.Contains(tar, poolImageTarGate) {
				t.Errorf("job %s: IMAGE_TAR %q reaches a pool runner", name, tar)
			}
			if !strings.Contains(s, "IMAGE_ID: ${{ needs.toolchain.outputs.id }}") {
				t.Errorf("job %s: %q does not take the hand-over image id", name, poolTcacheStep)
			}
		}
	}
	if consumers < 5 {
		t.Fatalf("found %d toolchain consumers", consumers)
	}
}

// stepExpr returns the ${{ }} expression of the first line of step that
// starts with key (after trimming), or "".
func stepExpr(step, key string) string {
	for _, line := range strings.Split(step, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), key)
		if !ok {
			continue
		}
		rest = strings.TrimSpace(rest)
		if i := strings.Index(rest, " #"); i >= 0 {
			rest = strings.TrimSpace(rest[:i])
		}
		rest, _ = strings.CutPrefix(rest, "${{")
		rest, _ = strings.CutSuffix(rest, "}}")
		return strings.TrimSpace(rest)
	}
	return ""
}

// actionsExpr evaluates the subset of the GitHub Actions expression language
// the pool gate uses: ||, &&, !, ==, !=, parentheses, 'strings', contains()
// and context paths looked up in ctx (a missing path is the empty string).
type actionsExpr struct {
	toks []string
	pos  int
	ctx  map[string]string
}

var actionsExprToken = regexp.MustCompile(`\s*('(?:[^']|'')*'|\|\||&&|==|!=|!|\(|\)|,|[A-Za-z_][A-Za-z0-9_.-]*)`)

func evalActionsExpr(t *testing.T, src string, ctx map[string]string) bool {
	t.Helper()
	e := &actionsExpr{ctx: ctx}
	rest := src
	for strings.TrimSpace(rest) != "" {
		m := actionsExprToken.FindStringSubmatchIndex(rest)
		if m == nil || m[0] != 0 {
			t.Fatalf("cannot tokenize %q at %q", src, rest)
		}
		e.toks = append(e.toks, rest[m[2]:m[3]])
		rest = rest[m[1]:]
	}
	v := e.or(t)
	if e.pos != len(e.toks) {
		t.Fatalf("trailing tokens in %q: %v", src, e.toks[e.pos:])
	}
	return truthy(v)
}

func truthy(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x != ""
	}
	return false
}

func (e *actionsExpr) peek() string {
	if e.pos < len(e.toks) {
		return e.toks[e.pos]
	}
	return ""
}

func (e *actionsExpr) next(t *testing.T, want string) {
	t.Helper()
	if e.peek() != want {
		t.Fatalf("expression: want %q, got %q", want, e.peek())
	}
	e.pos++
}

func (e *actionsExpr) or(t *testing.T) any {
	v := e.and(t)
	for e.peek() == "||" {
		e.pos++
		r := e.and(t)
		if !truthy(v) {
			v = r
		}
	}
	return v
}

func (e *actionsExpr) and(t *testing.T) any {
	v := e.cmp(t)
	for e.peek() == "&&" {
		e.pos++
		r := e.cmp(t)
		if truthy(v) {
			v = r
		}
	}
	return v
}

func (e *actionsExpr) cmp(t *testing.T) any {
	v := e.unary(t)
	if op := e.peek(); op == "==" || op == "!=" {
		e.pos++
		r := e.unary(t)
		eq := strings.EqualFold(fmt.Sprint(v), fmt.Sprint(r))
		return eq == (op == "==")
	}
	return v
}

func (e *actionsExpr) unary(t *testing.T) any {
	if e.peek() == "!" {
		e.pos++
		return !truthy(e.unary(t))
	}
	return e.primary(t)
}

func (e *actionsExpr) primary(t *testing.T) any {
	tok := e.peek()
	switch {
	case tok == "(":
		e.pos++
		v := e.or(t)
		e.next(t, ")")
		return v
	case strings.HasPrefix(tok, "'"):
		e.pos++
		return strings.ReplaceAll(tok[1:len(tok)-1], "''", "'")
	case tok == "contains":
		e.pos++
		e.next(t, "(")
		hay := fmt.Sprint(e.or(t))
		e.next(t, ",")
		needle := fmt.Sprint(e.or(t))
		e.next(t, ")")
		return strings.Contains(strings.ToLower(hay), strings.ToLower(needle))
	case tok == "true" || tok == "false":
		e.pos++
		return tok == "true"
	case tok != "" && tok != ")" && tok != ",":
		e.pos++
		return e.ctx[tok]
	}
	t.Fatalf("expression: unexpected token %q", tok)
	return nil
}

// TestPoolToolchainBuildRunsOnTheSelfHostedForge: off github.com (the
// self-hosted forge) preflight emits "ubuntu-latest" for both runner
// outputs, yet every toolchain consumer keeps its fixed self-hosted label
// there, so the pool step must still build the image once and hand it over
// (#2302 Codex round 4). On github.com the round-3 rule stays: the pool
// builds only when preflight puts both runner outputs on the pool.
func TestPoolToolchainBuildRunsOnTheSelfHostedForge(t *testing.T) {
	src := readWorkflow(t)
	jobIf := stepExpr(jobBlock(src, "toolchain"), "if:")
	if jobIf == "" {
		t.Fatal("the toolchain job has no if:")
	}
	const hosted = `"ubuntu-latest"`
	const selfHosted = `["self-hosted","linux","x64","bigdisk"]`
	const allSkipped = ",lint,image,lint-gates,coverage,coverage-total,static-analysis,build,nested-module-build,nested-module-test,build-raft,hsm-device,"
	cases := []struct {
		name, server, verdict, hit, docker, skip string
		want                                     bool
	}{
		{"github.com miss, docker hosted", "https://github.com", "run", "false", hosted, "", true},
		{"github.com hit", "https://github.com", "run", "true", hosted, "", false},
		{"github.com, docker on the pool", "https://github.com", "run", "false", selfHosted, "", false},
		{"self-hosted forge", "https://forge.example", "run", "false", hosted, "", false},
		{"preflight skips the run", "https://github.com", "skip", "false", hosted, "", false},
		{"merge queue skips every consumer", "https://github.com", "run", "false", hosted, allSkipped, false},
		{"merge queue skips lint only", "https://github.com", "run", "false", hosted, ",lint,", true},
	}
	for _, c := range cases {
		ctx := map[string]string{
			"github.server_url":                     c.server,
			"needs.preflight.outputs.verdict":       c.verdict,
			"needs.preflight.outputs.toolchain_hit": c.hit,
			"needs.preflight.outputs.runner_docker": c.docker,
			"needs.preflight.outputs.mq_skip":       c.skip,
		}
		if got := evalActionsExpr(t, jobIf, ctx); got != c.want {
			t.Errorf("%s: toolchain if: = %v, want %v", c.name, got, c.want)
		}
	}
	// Off github.com the toolchain job never runs, so every consumer must
	// run on a fixed self-hosted label and build from its host's cache.
	fixed := regexp.MustCompile(`github\.server_url == 'https://github\.com' && .*\|\| '([A-Za-z0-9_-]+)' \}\}`)
	for _, name := range tcacheJobs(src) {
		for _, line := range strings.Split(jobBlock(src, name), "\n") {
			trim := strings.TrimSpace(line)
			if !strings.HasPrefix(trim, "runs-on:") {
				continue
			}
			m := fixed.FindStringSubmatch(trim)
			if m == nil || strings.HasPrefix(m[1], "ubuntu") {
				t.Errorf("consumer %s does not keep a fixed self-hosted label off github.com: %s", name, trim)
			}
			break
		}
	}
}

// TestPoolRegistrySecretRequiredOnlyOnTheHandoff: the step that requires
// the CI_IMAGE_REGISTRY secret runs only when the pool build does. A
// same-repo GitHub PR whose preflight picks ubuntu-latest has CI_POOL true
// but no pool handoff; without the optional LAN-registry secret it must
// reach the hosted fallback, not fail ci-images (Codex round 4, P1).
func TestPoolRegistrySecretRequiredOnlyOnTheHandoff(t *testing.T) {
	src := readWorkflow(t)
	readers := 0
	for _, name := range workflowJobs(src) {
		for _, s := range jobSteps(jobBlock(src, name)) {
			if !strings.Contains(s, poolRegistryRef) {
				continue
			}
			readers++
			if !strings.Contains(s, "- name: Mask the LAN addresses") {
				t.Errorf("job %s: step %s reads the pool registry secret but is not the mask step", name, stepTitle(s))
			}
			expr := stepExpr(s, "CI_IMAGE_REGISTRY:")
			hostedCtx := map[string]string{"runner.environment": "github-hosted", poolRegistryRef: "registry.example:5000"}
			if evalActionsExpr(t, expr, hostedCtx) {
				t.Errorf("job %s: a GitHub-hosted runner receives the pool registry secret (%s)", name, expr)
			}
			poolCtx := map[string]string{"runner.environment": "self-hosted", poolRegistryRef: "registry.example:5000"}
			if !evalActionsExpr(t, expr, poolCtx) {
				t.Errorf("job %s: a pool runner does not receive the pool registry secret to mask (%s)", name, expr)
			}
		}
	}
	if readers == 0 {
		t.Fatal("no step reads secrets.CI_IMAGE_REGISTRY")
	}
}

// poolStubDocker records every call; `pull` of a pool tag fails (not pushed
// yet), image inspect answers an ID or a RepoDigest.
const poolStubDocker = `#!/bin/sh
echo "docker $*" >> "$STUB_DIR/calls"
case "$1" in
  pull)
    case "$*" in
      *@sha256:*) exit 0 ;;
      *) [ "${STUB_POOL_HAS_TAG:-}" = true ] && exit 0; exit 1 ;;
    esac ;;
  image)
    case "$*" in
      *RepoDigests*)
        echo "reg.example:5000/ci/go-xkms-ci-toolchain@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        echo "reg.example:5000/ci/go-xkms-ci-it@sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" ;;
      *) echo "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" ;;
    esac ;;
esac
exit 0
`

const poolStubMake = `#!/bin/sh
echo "make $*" >> "$STUB_DIR/calls"
case "$*" in
  *toolchain-image*) echo "go-xkms-toolchain:0123456789abcdef" ;;
  *it-image*) echo "go-xkms-ci-it:0123456789abcdef" ;;
esac
exit 0
`

func runPoolRegistry(t *testing.T, extraEnv []string, args ...string) (stdout, stderr, calls string, err error) {
	t.Helper()
	stub := t.TempDir()
	for name, body := range map[string]string{"docker": poolStubDocker, "make": poolStubMake} {
		if werr := os.WriteFile(filepath.Join(stub, name), []byte(body), 0o700); werr != nil { // #nosec G306 -- the stub must be executable
			t.Fatal(werr)
		}
	}
	script, aerr := filepath.Abs(filepath.Join(cachesRoot, poolRegistrySh))
	if aerr != nil {
		t.Fatal(aerr)
	}
	cmd := exec.Command(script, args...) // #nosec G204 -- the repository's own script
	cmd.Env = append(stubEnv(stub),
		"GITHUB_SERVER_URL=https://github.com", "GITHUB_REPOSITORY_OWNER=example",
		"GITHUB_RUN_ID=1", "GITHUB_RUN_ATTEMPT=1", "CI_STACK_PREFIX=xkmsci",
		"CI_PUBLISH=false", "CI_REGISTRY_BACKOFF=0", "RUNNER_TEMP="+stub,
		// The lint-gates job sets CI_POOL=true on same-repo PRs; a test
		// opts in through extraEnv (the last value of a key wins).
		"CI_POOL=false",
		// A pool consumer by default; the GitHub-hosted tests opt out.
		"RUNNER_ENVIRONMENT=self-hosted")
	cmd.Env = append(cmd.Env, extraEnv...)
	var out, errb strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	c, _ := os.ReadFile(filepath.Join(stub, "calls")) // #nosec G304 -- the test's own temp file
	return out.String(), errb.String(), string(c), err
}

func TestCIRegistryPoolUseNeverBuilds(t *testing.T) {
	_, stderr, calls, err := runPoolRegistry(t,
		[]string{"CI_POOL=true", "CI_IMAGE_REGISTRY=reg.example:5000/ci"}, "use", "toolchain", "")
	if err == nil {
		t.Errorf("use with an empty reference on a same-repo PR succeeded; it must fail")
	}
	if strings.Contains(calls, "docker-build-toolchain") {
		t.Errorf("use built the toolchain image on the consumer's runner:\n%s", calls)
	}
	if !strings.Contains(stderr, "same-repo pull request") {
		t.Errorf("use did not say why it failed: %s", stderr)
	}
}

func TestCIRegistryPoolUsePullsThePoolDigest(t *testing.T) {
	ref := "go-xkms-ci-toolchain@sha256:" + strings.Repeat("a", 64)
	stdout, stderr, calls, err := runPoolRegistry(t,
		[]string{"CI_POOL=true", "CI_IMAGE_REGISTRY=reg.example:5000/ci"}, "use", "toolchain", ref)
	if err != nil {
		t.Fatalf("use of a pool reference failed: %v\n%s", err, stderr)
	}
	if !strings.Contains(calls, "docker pull --quiet reg.example:5000/ci/"+ref) {
		t.Errorf("use did not pull the pool image by digest:\n%s", calls)
	}
	if strings.Contains(calls, "docker-build-toolchain") {
		t.Errorf("use built the toolchain image:\n%s", calls)
	}
	if !strings.Contains(stdout, "TOOLCHAIN_IMAGE=reg.example:5000/ci/"+ref) {
		t.Errorf("use did not export the pool image: %s", stdout)
	}
}

// TestCIRegistryPoolUseRefusesAPoolRefOnAHostedRunner: a GitHub-hosted
// runner cannot reach the LAN pool registry, so a pool reference there is a
// workflow fault named at once, never a pull that times out or a build
// (#2302 Codex round 3 P1).
func TestCIRegistryPoolUseRefusesAPoolRefOnAHostedRunner(t *testing.T) {
	ref := "go-xkms-ci-toolchain@sha256:" + strings.Repeat("a", 64)
	_, stderr, calls, err := runPoolRegistry(t,
		[]string{"CI_POOL=true", "CI_IMAGE_REGISTRY=reg.example:5000/ci", "RUNNER_ENVIRONMENT=github-hosted"}, "use", "toolchain", ref)
	if err == nil {
		t.Errorf("use of a pool reference on a GitHub-hosted runner succeeded; it must fail")
	}
	if strings.Contains(calls, "docker pull") || strings.Contains(calls, "docker-build-toolchain") {
		t.Errorf("use pulled or built on a GitHub-hosted runner:\n%s", calls)
	}
	if !strings.Contains(stderr, "pool image reference on a GitHub-hosted runner") {
		t.Errorf("use did not say why it failed: %s", stderr)
	}
}

// TestCIRegistryPoolUseBuildsLocallyOnAHostedRunner: when preflight puts the
// consumers on GitHub-hosted runners, ci-images skips the pool step and hands
// "" for content main has not published; the consumer builds it as before
// the pool existed.
func TestCIRegistryPoolUseBuildsLocallyOnAHostedRunner(t *testing.T) {
	_, stderr, calls, err := runPoolRegistry(t,
		[]string{"CI_POOL=true", "CI_IMAGE_REGISTRY=reg.example:5000/ci", "RUNNER_ENVIRONMENT=github-hosted"}, "use", "toolchain", "")
	if err != nil {
		t.Fatalf("use with no reference on a GitHub-hosted runner failed: %v\n%s", err, stderr)
	}
	if !strings.Contains(calls, "docker-build-toolchain") {
		t.Errorf("use did not build the toolchain image on the hosted runner:\n%s", calls)
	}
	if strings.Contains(calls, "docker push") {
		t.Errorf("use pushed from a consumer:\n%s", calls)
	}
}

func TestCIRegistryPoolBuildsOnceAndPushes(t *testing.T) {
	stdout, stderr, calls, err := runPoolRegistry(t,
		[]string{"CI_POOL=true", "CI_IMAGE_REGISTRY=reg.example:5000/ci"}, "pool", "toolchain")
	if err != nil {
		t.Fatalf("pool toolchain failed: %v\n%s", err, stderr)
	}
	if strings.Count(calls, "docker-build-toolchain") != 1 {
		t.Errorf("pool did not build the toolchain image exactly once:\n%s", calls)
	}
	if !strings.Contains(calls, "docker push reg.example:5000/ci/go-xkms-ci-toolchain:0123456789abcdef") {
		t.Errorf("pool did not push the hash tag to the pool registry:\n%s", calls)
	}
	want := "go-xkms-ci-toolchain@sha256:" + strings.Repeat("a", 64)
	if strings.TrimSpace(stdout) != want {
		t.Errorf("pool printed %q, want the registry-free digest reference %q", stdout, want)
	}
	if strings.Contains(stdout+stderr, "reg.example") {
		t.Errorf("pool printed the registry address:\nstdout=%s\nstderr=%s", stdout, stderr)
	}
}

// TestCIRegistryPoolReusesAPublishedImage pins pool()'s cache hit: when the
// content-hash tag already pulls from the pool registry, pool returns that
// image's digest and neither builds, tags nor pushes (#2302 Codex P1).
func TestCIRegistryPoolNeverTrustsAnExistingTag(t *testing.T) {
	// #2302 Codex round 5: the content tag is predictable, so an image
	// already under it in the pool registry may have been planted. pool never
	// looks it up: it builds, pushes and prints the digest of what it pushed.
	for family, hex := range map[string]string{"toolchain": "a", "it": "c"} {
		t.Run(family, func(t *testing.T) {
			stdout, stderr, calls, err := runPoolRegistry(t,
				[]string{"CI_POOL=true", "CI_IMAGE_REGISTRY=reg.example:5000/ci", "STUB_POOL_HAS_TAG=true"},
				"pool", family)
			if err != nil {
				t.Fatalf("pool %s failed: %v\n%s", family, err, stderr)
			}
			if strings.Contains(calls, "docker pull") {
				t.Errorf("pool pulled the tag from the pool registry instead of building it:\n%s", calls)
			}
			if strings.Count(calls, "docker-build-"+family) != 1 {
				t.Errorf("pool did not build the %s image exactly once although the tag exists:\n%s", family, calls)
			}
			if !strings.Contains(calls, "docker push reg.example:5000/ci/go-xkms-ci-"+family+":0123456789abcdef") {
				t.Errorf("pool did not push the image it built:\n%s", calls)
			}
			want := "go-xkms-ci-" + family + "@sha256:" + strings.Repeat(hex, 64)
			if strings.TrimSpace(stdout) != want {
				t.Errorf("pool printed %q, want the digest of the pushed image %q", stdout, want)
			}
		})
	}
}

func TestCIRegistryPoolRefusesOutsideAPool(t *testing.T) {
	// The lint-gates job runs these tests with CI_POOL=true in its env on a
	// same-repo PR (Codex on #2302); the helper must not inherit it.
	t.Setenv("CI_POOL", "true")
	_, _, calls, err := runPoolRegistry(t, []string{"CI_IMAGE_REGISTRY=reg.example:5000/ci"}, "pool", "toolchain")
	if err == nil {
		t.Errorf("pool ran without CI_POOL=true")
	}
	if strings.Contains(calls, "docker push") {
		t.Errorf("pool pushed without CI_POOL=true:\n%s", calls)
	}
}
