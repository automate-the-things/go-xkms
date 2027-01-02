package buildgates

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
		Needs       needsList         `yaml:"needs"`
		Uses        string            `yaml:"uses"`
	} `yaml:"jobs"`
}

// toolchainImageProblems lists what breaks the v1.77 shape: the workflow runs
// on a push to main and a dispatch only, and `packages: write` sits on its
// one publishing job alone. toolchain-image.yml v2 (ci-template v1.81) adds
// the failure-issue job, a caller of failure-issue.yml that needs the publish
// job and only files the workflow's issue: it is not a second publishing job,
// and it must not hold packages: write (the template grants it issues: write
// alone).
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
	publishing := 0
	for name, j := range wf.Jobs {
		// v1.81: the failure-issue caller needs every other job and calls
		// failure-issue.yml; nothing else is exempt.
		if name == failureIssueJob && j.Uses == failureIssueWorkflow && len(j.Needs) == len(wf.Jobs)-1 && !slices.Contains(j.Needs, name) {
			if v, ok := j.Permissions["packages"]; ok && v != "read" && v != "none" {
				problems = append(problems, "job "+name+" grants packages: "+v)
			}
			continue
		}
		publishing++
		if j.Permissions["packages"] != "write" {
			problems = append(problems, "job "+name+" lacks packages: write")
		}
	}
	if publishing != 1 {
		problems = append(problems, "toolchain-image.yml must have exactly one job besides failure-issue")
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
  failure-issue:
    needs: [publish]
    permissions:
      issues: write
    uses: ./.github/workflows/failure-issue.yml
`
	cases := []struct{ name, old, new, want string }{
		{"good", "", "", ""},
		{"v1.77 shape without failure-issue", "  failure-issue:\n    needs: [publish]\n    permissions:\n      issues: write\n    uses: ./.github/workflows/failure-issue.yml\n", "", ""},
		{"a second caller job", "  failure-issue:\n", "  failure-issue-2:\n", "exactly one job"},
		{"failure-issue with packages: write", "      issues: write\n", "      issues: write\n      packages: write\n", "job failure-issue grants packages: write"},
		{"failure-issue that runs steps", "    uses: ./.github/workflows/failure-issue.yml\n", "", "job failure-issue lacks packages: write"},
		{"failure-issue that does not need publish", "    needs: [publish]\n", "", "job failure-issue lacks packages: write"},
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
		"\n  INTEGRATION_PATTERN: '^(",
		"      integration_paths: ${{ steps.diff.outputs.integration_paths }}   # v1.76\n",
		"          docs_only=false lint_gates=true integration_paths=true\n",
		"          if [ \"$EVENT\" = pull_request ] && [ \"$CI_FULL_TIER\" = true ]; then\n",
		"grep -qE \"$INTEGRATION_PATTERN\" || integration_paths=false\n",
		"          echo \"integration_paths=$integration_paths\" >> \"$GITHUB_OUTPUT\"\n",
		// v1.80: the merge queue skip follows the v1.76 clause.
		"needs.preflight.outputs.verdict == 'run' && needs.preflight.outputs.integration_paths != 'false' && !contains(needs.preflight.outputs.mq_skip, ',integration,') }}\n",
		"          INTEGRATION_SEL: ${{ needs.preflight.outputs.integration_paths != 'false' }}\n",
		"          PULL: ${{ github.event_name == 'pull_request' }}   # v1.76\n",
		"elif [ \"$3\" = full ] && [ \"${PULL}\" = true ] && [ \"${INTEGRATION_SEL}\" != true ]; then\n                  echo \"SKIP $1 (no changed file matches INTEGRATION_PATTERN)\"\n",
		// v1.73: a draft's held PR run skips CI Gate under the merge queue.
		"&& !(github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true' && needs.preflight.result == 'success' && needs.preflight.outputs.verdict == 'held' && startsWith(needs.preflight.outputs.hold, 'draft')) }}\n",
		// v1.77, moved by v1.85 (ci-images retired): each consumer pulls the
		// toolchain image from the cache first, with the hand-over refs.
		"      - name: Pull the toolchain image from the registry cache\n        id: tcache\n        env:\n          GHCR_TOKEN: ",
		"GHCR_TOKEN: ${{ github.server_url == 'https://github.com' && secrets.GITHUB_TOKEN || '' }}   # v1.77: packages: read\n",
	} {
		if !strings.Contains(ci, want) {
			t.Errorf("%s lacks %q", path, want)
		}
	}
	if i := strings.Index(ci, "id: tcache"); i < 0 || i > strings.Index(ci, "      - name: Build the toolchain image\n") {
		t.Errorf("%s: the toolchain cache pull must come before the fallback Build the toolchain image", path)
	}
}

// TestCIIntegrationPatternNarrowed pins issue #2700 (hosted CI cut 2): a
// ci:full pull request runs Integration only when a changed file is one the
// integration tests exercise. The diff step tests each changed path with
// `grep -qE "$INTEGRATION_PATTERN"`; the pattern uses only ERE syntax that Go's
// regexp reads the same way, so each case below is what grep decides.
func TestCIIntegrationPatternNarrowed(t *testing.T) {
	const path = "../../.github/workflows/ci.yml"
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	m := regexp.MustCompile(`\n  INTEGRATION_PATTERN: '([^'\n]*)'\n`).FindAllStringSubmatch(string(data), -1)
	if len(m) != 1 {
		t.Fatalf("%s: want exactly one INTEGRATION_PATTERN env line, found %d", path, len(m))
	}
	re, err := regexp.Compile(m[0][1])
	if err != nil {
		t.Fatalf("%s: INTEGRATION_PATTERN %q does not compile: %v", path, m[0][1], err)
	}
	for _, p := range []string{
		"test/integration/acmeserver/acme_test.go",
		"test/integration/compose.suite.yml",
		"test/docker/swtpm/Dockerfile",
		"test/mocks/ca_mock.go",
		"pkg/ca/ca.go",
		"internal/server/server.go",
		"cmd/xkmsd/main.go",
		"api/proto/xkms.proto",
		"sdk/go/client.go",
		"web/embed.go",
		"configs/xkmsd-integration.yaml",
		"build/docker/Dockerfile.integration",
		"scripts/go-build-tags.mk",
		"Makefile",
		"Dockerfile.server",
		"docker-compose.yml",
		".dockerignore",
		"go.mod",
		"go.sum",
		".github/workflows/ci.yml",
	} {
		if !re.MatchString(p) {
			t.Errorf("INTEGRATION_PATTERN misses %s, which the integration tests exercise", p)
		}
	}
	for _, p := range []string{
		"README.md",
		"CHANGELOG.md",
		"ROADMAP.md",
		"docs/SPEC.md",
		"changelog.d/ci.md",
		"examples/client/main.go",
		"assets/logo.svg",
		"deploy/systemd/xkmsd.service",
		"sdk/ts/src/index.ts",
		"test/e2e/run.sh",
		"test/lint/lint_test.go",
		"test/scripts/retry.test.sh",
		".github/workflows/nightly.yml",
		".github/workflows/testdata/ci-v184-tests.py",
		".golangci.yml",
		"VERSION",
	} {
		if re.MatchString(p) {
			t.Errorf("INTEGRATION_PATTERN matches %s: a ci:full PR touching only it would run Integration", p)
		}
	}
}

// pushWorkflow is the part of a workflow the push-event check reads.
type pushWorkflow struct {
	On   map[string]yaml.Node `yaml:"on"`
	Env  map[string]string    `yaml:"env"`
	Jobs map[string]struct {
		If     string    `yaml:"if"`
		RunsOn yaml.Node `yaml:"runs-on"`
		Steps  []struct {
			ID  string            `yaml:"id"`
			If  string            `yaml:"if"`
			Env map[string]string `yaml:"env"`
			Run string            `yaml:"run"`
		} `yaml:"steps"`
	} `yaml:"jobs"`
}

// pushPROnly are the fields that exist on a pull_request event alone: on a
// push to main they are null or empty, so a step keyed on them misses.
var pushPROnly = []string{"github.event.pull_request", "github.head_ref", "github.base_ref", "event_name == 'pull_request'", "GITHUB_HEAD_REF", "GITHUB_BASE_REF"}

// pushEval evaluates a GitHub Actions expression (with or without ${{ }})
// against ctx, the context of a run: a push to main in most gates. A path
// under github.event.pull_request is null when ctx holds no such path; once it
// holds one, and for every other path, a path missing from ctx is an error, so
// a condition never passes on an unknown value.
func pushEval(expr string, ctx map[string]any) (any, error) {
	expr = strings.TrimSpace(expr)
	if strings.HasPrefix(expr, "${{") && strings.HasSuffix(expr, "}}") {
		expr = strings.TrimSpace(expr[3 : len(expr)-2])
	}
	if expr == "" {
		return true, nil
	}
	toks, err := pushTokens(expr)
	if err != nil {
		return nil, err
	}
	p := &pushParser{toks: toks, ctx: ctx}
	v := p.or()
	if p.err == nil && p.pos != len(p.toks) {
		p.err = fmt.Errorf("unexpected %q", p.toks[p.pos])
	}
	return v, p.err
}

func pushTokens(s string) ([]string, error) {
	var toks []string
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case c == '\'':
			j := i + 1
			for ; j < len(s); j++ {
				if s[j] == '\'' {
					if j+1 < len(s) && s[j+1] == '\'' {
						j++
						continue
					}
					break
				}
			}
			if j >= len(s) {
				return nil, errors.New("unterminated string")
			}
			toks = append(toks, s[i:j+1])
			i = j + 1
		case i+1 < len(s) && slices.Contains([]string{"==", "!=", "&&", "||"}, s[i:i+2]):
			toks = append(toks, s[i:i+2])
			i += 2
		case strings.IndexByte("()!,", c) >= 0:
			toks = append(toks, s[i:i+1])
			i++
		default:
			j := i
			for j < len(s) && (s[j] == '_' || s[j] == '-' || s[j] == '.' || s[j] == '*' ||
				(s[j] >= 'a' && s[j] <= 'z') || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= '0' && s[j] <= '9')) {
				j++
			}
			if j == i {
				return nil, fmt.Errorf("unexpected character %q", c)
			}
			toks = append(toks, s[i:j])
			i = j
		}
	}
	return toks, nil
}

// pushArray is an array of strings: a list fromJSON read, or one the event
// carries. contains() looks for a whole item in it, not for a part of its text.
type pushArray struct {
	text  string
	items []string
}

// pushPRField reports whether a context path is a field of the pull request.
func pushPRField(path string) bool {
	return path == "github.event.pull_request" || strings.HasPrefix(path, "github.event.pull_request.")
}

// hasPRField reports whether the context describes a pull request.
func (p *pushParser) hasPRField() bool {
	for path := range p.ctx {
		if pushPRField(path) {
			return true
		}
	}
	return false
}

type pushParser struct {
	toks []string
	pos  int
	ctx  map[string]any
	err  error
}

func (p *pushParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return ""
}

func (p *pushParser) next() string {
	t := p.peek()
	p.pos++
	return t
}

func (p *pushParser) fail(err error) any {
	if p.err == nil {
		p.err = err
	}
	return nil
}

// or and and return an operand, as GitHub does, not a coerced boolean.
func (p *pushParser) or() any {
	v := p.and()
	for p.peek() == "||" {
		p.next()
		r := p.and()
		if !pushTruthy(v) {
			v = r
		}
	}
	return v
}

func (p *pushParser) and() any {
	v := p.cmp()
	for p.peek() == "&&" {
		p.next()
		r := p.cmp()
		if pushTruthy(v) {
			v = r
		}
	}
	return v
}

func (p *pushParser) cmp() any {
	v := p.unary()
	for op := p.peek(); op == "==" || op == "!="; op = p.peek() {
		p.next()
		eq := pushEq(v, p.unary())
		v = eq == (op == "==")
	}
	return v
}

func (p *pushParser) unary() any {
	if p.peek() == "!" {
		p.next()
		return !pushTruthy(p.unary())
	}
	return p.primary()
}

func (p *pushParser) primary() any {
	t := p.next()
	switch {
	case t == "":
		return p.fail(errors.New("unexpected end"))
	case t == "(":
		v := p.or()
		if p.next() != ")" {
			return p.fail(errors.New("missing )"))
		}
		return v
	case strings.HasPrefix(t, "'"):
		return strings.ReplaceAll(t[1:len(t)-1], "''", "'")
	case t == "true" || t == "false":
		return t == "true"
	case t == "null":
		return nil
	case t[0] >= '0' && t[0] <= '9':
		f, err := strconv.ParseFloat(t, 64)
		if err != nil {
			return p.fail(err)
		}
		return f
	case p.peek() == "(":
		p.next()
		var args []any
		for p.peek() != ")" && p.err == nil {
			args = append(args, p.or())
			if p.peek() == "," {
				p.next()
			} else if p.peek() != ")" {
				return p.fail(fmt.Errorf("bad arguments to %s", t))
			}
		}
		p.next()
		return p.call(t, args)
	}
	if v, ok := p.ctx[t]; ok {
		return v
	}
	if pushPRField(t) && !p.hasPRField() {
		return nil
	}
	return p.fail(fmt.Errorf("unknown context %s", t))
}

func (p *pushParser) call(name string, args []any) any {
	switch name {
	case "always", "success":
		return true
	case "cancelled", "failure":
		return false
	case "fromJSON":
		// v1.85: the hand-over prefix reads fromJSON('["success","skipped"]').
		// What is not an array of strings stays the text it was.
		if len(args) != 1 {
			return p.fail(fmt.Errorf("fromJSON takes 1 argument"))
		}
		array := pushArray{text: pushString(args[0])}
		if json.Unmarshal([]byte(array.text), &array.items) != nil || array.items == nil {
			return args[0]
		}
		return array
	case "format":
		// v1.95.0: preflight's runs-on puts CI_LIGHT_RUNNER into its label list.
		if len(args) < 1 {
			return p.fail(fmt.Errorf("format takes at least 1 argument"))
		}
		s := pushString(args[0])
		for i, a := range args[1:] {
			s = strings.ReplaceAll(s, fmt.Sprintf("{%d}", i), pushString(a))
		}
		return s
	case "contains", "startsWith", "endsWith":
		if len(args) != 2 {
			return p.fail(fmt.Errorf("%s takes 2 arguments", name))
		}
		if array, ok := args[0].(pushArray); ok && name == "contains" {
			return slices.ContainsFunc(array.items, func(item string) bool { return strings.EqualFold(item, pushString(args[1])) })
		}
		s, ok := args[0].(string)
		if !ok {
			return false // null (an absent array) contains nothing
		}
		// The text of a fromJSON array is searched by whole element, as GitHub
		// does: an unset variable is not in it.
		var list []string
		if name == "contains" && strings.HasPrefix(s, "[") && json.Unmarshal([]byte(s), &list) == nil {
			want := pushString(args[1])
			return slices.ContainsFunc(list, func(e string) bool { return strings.EqualFold(e, want) })
		}
		s, sub := strings.ToLower(s), strings.ToLower(pushString(args[1]))
		switch name {
		case "contains":
			return strings.Contains(s, sub)
		case "startsWith":
			return strings.HasPrefix(s, sub)
		}
		return strings.HasSuffix(s, sub)
	}
	return p.fail(fmt.Errorf("unknown function %s", name))
}

func pushTruthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case float64:
		return x != 0
	case string:
		return x != ""
	}
	return true
}

// pushEq compares as GitHub does: strings case-insensitively, other types
// after a conversion to number (null and ” are 0, a non-number is NaN).
func pushEq(a, b any) bool {
	as, aok := a.(string)
	bs, bok := b.(string)
	if aok && bok {
		return strings.EqualFold(as, bs)
	}
	return pushNum(a) == pushNum(b)
}

func pushNum(v any) float64 {
	switch x := v.(type) {
	case nil:
		return 0
	case bool:
		if x {
			return 1
		}
		return 0
	case float64:
		return x
	case string:
		if strings.TrimSpace(x) == "" {
			return 0
		}
		if f, err := strconv.ParseFloat(strings.TrimSpace(x), 64); err == nil {
			return f
		}
	}
	return math.NaN()
}

func pushString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case string:
		return x
	case pushArray:
		return x.text
	}
	return fmt.Sprint(v)
}

// pushOnMain reports whether a workflow's on: push covers refs/heads/main.
func pushOnMain(on map[string]yaml.Node) bool {
	n, ok := on["push"]
	if !ok {
		return false
	}
	var p struct {
		Branches       []string `yaml:"branches"`
		BranchesIgnore []string `yaml:"branches-ignore"`
	}
	if err := n.Decode(&p); err != nil {
		return false
	}
	return (len(p.Branches) == 0 || slices.Contains(p.Branches, "main")) && !slices.Contains(p.BranchesIgnore, "main")
}

// pushEventProblems checks that the v1.73, v1.76 and v1.77 changes hold on
// a push to main (no pull request, preflight verdict `run`): ci is ci.yml,
// ti toolchain-image.yml, script ci-image-cache.sh. It runs preflight's
// diff step in bash (in dir) to learn integration_paths on that event.
func pushEventProblems(ci, ti, script []byte, dir string) []string {
	var problems []string
	base := map[string]any{
		"github.event_name": "push",
		"github.ref":        "refs/heads/main",
		"github.ref_name":   "main",
		"github.head_ref":   "",
		"github.base_ref":   "",
		"github.server_url": "https://github.com",
		"github.repository": "owner/repo",
		"github.workflow":   "CI",
		// v1.87.0: the diff step reads the push's two commits. This is a push
		// without a readable previous commit, so every job runs.
		"github.event.before": strings.Repeat("0", 40),
		"github.sha":          strings.Repeat("1", 40),
		"github.token":        "token",
	}
	with := func(kv ...any) map[string]any {
		m := maps.Clone(base)
		for i := 0; i+1 < len(kv); i += 2 {
			m[kv[i].(string)] = kv[i+1]
		}
		return m
	}
	holds := func(what, expr string, ctx map[string]any) {
		v, err := pushEval(expr, ctx)
		if err != nil {
			problems = append(problems, what+": "+err.Error())
		} else if !pushTruthy(v) {
			problems = append(problems, what+" is false on a push to main: "+strings.TrimSpace(expr))
		}
	}
	prOnly := func(what, text string) {
		for _, f := range pushPROnly {
			if strings.Contains(text, f) {
				problems = append(problems, what+" reads the pull-request-only "+f)
			}
		}
	}

	// toolchain-image.yml: triggered by the push and its job runs on it.
	var tw pushWorkflow
	if err := yaml.Unmarshal(ti, &tw); err != nil {
		return []string{"toolchain-image.yml: parse: " + err.Error()}
	}
	if !pushOnMain(tw.On) {
		problems = append(problems, "toolchain-image.yml: on: push does not cover main")
	}
	for name, j := range tw.Jobs {
		holds("toolchain-image.yml job "+name+" if:", j.If, base)
	}
	prOnly("ci-image-cache.sh", string(script))

	var cw pushWorkflow
	if err := yaml.Unmarshal(ci, &cw); err != nil {
		return append(problems, "ci.yml: parse: "+err.Error())
	}
	if !pushOnMain(cw.On) {
		problems = append(problems, "ci.yml: on: push does not cover main")
	}
	// Workflow env: an entry this context cannot evaluate is one no checked
	// step reads; CI_FULL_TIER and CI_PUBLISH must be true on the push.
	envCtx := with()
	for k, v := range cw.Env {
		if r, err := pushEval(v, base); err == nil {
			envCtx["env."+k] = pushString(r)
		}
	}
	for _, k := range []string{"CI_FULL_TIER", "CI_PUBLISH"} {
		if envCtx["env."+k] != "true" {
			problems = append(problems, "ci.yml: env "+k+" is not true on a push to main")
		}
	}

	// v1.95.0: preflight on ubuntu-latest for a push to main, whatever the
	// variables hold (TestCIPreflightPlacement); its diff step keeps integration_paths true off a pull request.
	pre := cw.Jobs["preflight"]
	if pre.RunsOn.Value != preflightRunsOn {
		problems = append(problems, "ci.yml: preflight runs-on is not the v1.95.0 placement")
	}
	outputs := map[string]string{}
	found := false
	for _, s := range pre.Steps {
		if s.ID != "diff" {
			continue
		}
		found = true
		// v1.84.0: the step reads CI_MERGE_QUEUE, and a push to main runs
		// every scope with the queue on or off, so both give the same outputs.
		for _, mq := range []string{"", "true"} {
			ctx := with("steps.guard.outputs.verdict", "run", "vars.CI_MERGE_QUEUE", mq)
			holds("ci.yml preflight step diff if: (CI_MERGE_QUEUE='"+mq+"')", s.If, ctx)
			out := filepath.Join(dir, "github_output_mq"+mq)
			env := []string{"PATH=" + os.Getenv("PATH"), "GITHUB_OUTPUT=" + out}
			for k, v := range envCtx {
				if name, ok := strings.CutPrefix(k, "env."); ok {
					env = append(env, name+"="+v.(string))
				}
			}
			for k, v := range s.Env {
				r, err := pushEval(v, ctx)
				if err != nil {
					problems = append(problems, "ci.yml preflight step diff env "+k+": "+err.Error())
				}
				env = append(env, k+"="+pushString(r))
			}
			cmd := exec.Command("bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", s.Run)
			cmd.Dir, cmd.Env = dir, env
			if b, err := cmd.CombinedOutput(); err != nil {
				problems = append(problems, "ci.yml preflight step diff fails on a push (CI_MERGE_QUEUE='"+mq+"'): "+err.Error()+": "+string(b))
			}
			data, _ := os.ReadFile(out)
			got := map[string]string{}
			for _, line := range strings.Split(string(data), "\n") {
				if k, v, ok := strings.Cut(line, "="); ok {
					got[k] = v
				}
			}
			if mq == "" {
				outputs = got
			} else if !maps.Equal(got, outputs) {
				problems = append(problems, fmt.Sprintf("ci.yml preflight step diff outputs on a push to main differ with CI_MERGE_QUEUE='%s': %v, want %v", mq, got, outputs))
			}
		}
	}
	if !found {
		problems = append(problems, "ci.yml: preflight has no step id diff")
	}
	if outputs["integration_paths"] != "true" {
		problems = append(problems, "ci.yml: preflight integration_paths is "+outputs["integration_paths"]+" on a push to main, want true")
	}
	if outputs["docs_push"] != "false" {
		problems = append(problems, "ci.yml: preflight docs_push is "+outputs["docs_push"]+" on a push without a readable previous commit, want false")
	}
	needs := with(
		"needs.preflight.result", "success",
		"needs.preflight.outputs.docs_push", outputs["docs_push"],
		"needs.preflight.outputs.verdict", "run",
		"needs.preflight.outputs.hold", "",
		"needs.preflight.outputs.docs_only", outputs["docs_only"],
		"needs.preflight.outputs.lint_gates", outputs["lint_gates"],
		"needs.preflight.outputs.integration_paths", outputs["integration_paths"],
		"needs.preflight.outputs.full_paths", outputs["full_paths"],
		// v1.80: only a merge_group run sets mq_skip; on a push it is empty.
		"needs.preflight.outputs.mq_skip", "",
		// v1.85: the toolchain job skips on preflight's hit; the images job
		// succeeded for a push run that reaches integration.
		"needs.toolchain.result", "skipped",
		"needs.integration-images.result", "success",
	)

	// v1.77, moved by v1.85/v1.86 (ci-images retired): lint, the toolchain
	// consumer that runs on every push, runs, and its toolchain cache pull
	// runs, on the push and reads no pull-request-only field.
	const consumer = "lint"
	images := cw.Jobs[consumer]
	holds("ci.yml job "+consumer+" if:", images.If, needs)
	found = false
	for _, s := range images.Steps {
		if s.ID != "tcache" {
			continue
		}
		found = true
		ctx := maps.Clone(envCtx)
		maps.Copy(ctx, needs)
		ctx["secrets.GITHUB_TOKEN"] = "token"
		if s.If != "" {
			holds("ci.yml step tcache if:", s.If, ctx)
		}
		prOnly("ci.yml step tcache if:", s.If)
		prOnly("ci.yml step tcache run", s.Run)
		for k, v := range s.Env {
			prOnly("ci.yml step tcache env "+k, v)
		}
		// The registry token is the one env value a push must fill; the
		// hand-over refs come from preflight and toolchain outputs.
		if r, err := pushEval(s.Env["GHCR_TOKEN"], ctx); err != nil {
			problems = append(problems, "ci.yml step tcache env GHCR_TOKEN: "+err.Error())
		} else if pushString(r) == "" {
			problems = append(problems, "ci.yml step tcache env GHCR_TOKEN is empty on a push to main")
		}
	}
	if !found {
		problems = append(problems, "ci.yml: "+consumer+" has no step id tcache")
	}

	// v1.76 Integration and v1.73 CI Gate, found by their clauses.
	var integ, gate int
	for name, j := range cw.Jobs {
		if strings.Contains(j.If, "needs.preflight.outputs.integration_paths") {
			// The images job mirrors Integration's if; integration_shards_test pins the copy.
			if name != imagesJob {
				integ++
			}
			holds("ci.yml integration job "+name+" if:", j.If, needs)
		}
		if strings.Contains(j.If, "startsWith(needs.preflight.outputs.hold, 'draft')") {
			gate++
			for _, mq := range []string{"", "true"} {
				ctx := maps.Clone(needs)
				ctx["vars.CI_MERGE_QUEUE"] = mq
				holds("ci.yml CI Gate job "+name+" if: (CI_MERGE_QUEUE='"+mq+"')", j.If, ctx)
			}
		}
	}
	if integ != 1 {
		problems = append(problems, fmt.Sprintf("ci.yml: %d integration jobs read integration_paths, want 1", integ))
	}
	if gate != 1 {
		problems = append(problems, fmt.Sprintf("ci.yml: %d CI Gate jobs carry the v1.73 draft clause, want 1", gate))
	}
	slices.Sort(problems)
	return problems
}

// TestPushEventMainV177 proves the PR #2528 rollout (ci-template v1.73
// draft gate skip, v1.76 INTEGRATION_PATTERN and hosted preflight, v1.77
// toolchain cache pull) holds on a push to main, not only on a pull request.
func TestPushEventMainV177(t *testing.T) {
	read := func(path string) []byte {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return data
	}
	ci := read("../../.github/workflows/ci.yml")
	ti := read("../../.github/workflows/toolchain-image.yml")
	script := read("../../scripts/ci-image-cache.sh")
	for _, p := range pushEventProblems(ci, ti, script, t.TempDir()) {
		t.Error(p)
	}
}

func TestPushEventMainV177CanFail(t *testing.T) {
	for _, c := range []struct {
		expr string
		want bool
	}{
		{"${{ !github.event.pull_request.draft }}", true},
		{"contains(github.event.pull_request.labels.*.name, 'ci:full')", false},
		{"github.event_name == 'PUSH' && github.ref == 'refs/heads/main'", true},
		{"github.event_name == 'pull_request' || github.head_ref != ''", false},
		{"(github.event_name != 'pull_request' && 'x') || 'y'", true},
		{"github.event.pull_request.draft == 'false'", false},
	} {
		v, err := pushEval(c.expr, map[string]any{"github.event_name": "push", "github.ref": "refs/heads/main", "github.head_ref": ""})
		if err != nil || pushTruthy(v) != c.want {
			t.Errorf("pushEval(%q) = %v, %v; want %v", c.expr, v, err, c.want)
		}
	}
	if _, err := pushEval("vars.UNKNOWN == 'x'", nil); err == nil {
		t.Error("pushEval accepted an unknown context")
	}

	pr := map[string]any{
		"github.event_name":                       "pull_request",
		"github.event.pull_request.labels.*.name": pushArray{items: []string{"ci:full"}},
		"needs.toolchain.result":                  "",
	}
	for _, c := range []struct {
		expr string
		want bool
	}{
		{"contains(github.event.pull_request.labels.*.name, 'CI:full')", true},
		{"contains(github.event.pull_request.labels.*.name, 'ci')", false},
		{`contains(fromJSON('["success","skipped"]'), 'skipped')`, true},
		{`contains(fromJSON('["success","skipped"]'), 'skip')`, false},
		{`contains(fromJSON('["success","skipped"]'), needs.toolchain.result)`, false},
	} {
		v, err := pushEval(c.expr, pr)
		if err != nil || pushTruthy(v) != c.want {
			t.Errorf("pushEval(%q) on a pull request = %v, %v; want %v", c.expr, v, err, c.want)
		}
	}
	if _, err := pushEval("!github.event.pull_request.draft", pr); err == nil {
		t.Error("pushEval took a pull request field the context leaves out for null")
	}
	bare := map[string]any{"github.event_name": "pull_request"}
	if v, err := pushEval("github.event.pull_request.draft", bare); v != nil || err != nil {
		t.Errorf("a pull request field of a context without any = %v, %v; want null", v, err)
	}

	read := func(path string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		return string(data)
	}
	ci := read("../../.github/workflows/ci.yml")
	ti := read("../../.github/workflows/toolchain-image.yml")
	script := read("../../scripts/ci-image-cache.sh")
	cases := []struct{ name, file, old, new, want string }{
		{"tcache gated on pull_request", "ci",
			"        if: ${{ needs.preflight.outputs.docs_push != 'true' }}   # v1.87.0\n        id: tcache\n",
			"        if: ${{ env.CI_PUBLISH == 'true' && github.event_name == 'pull_request' }}\n        id: tcache\n",
			"step tcache if:"},
		{"tcache keyed on head_ref", "ci",
			"          GHCR_TOKEN: ${{ github.server_url",
			"          TCACHE_REF: ${{ github.head_ref }}\n          GHCR_TOKEN: ${{ github.server_url",
			"tcache env TCACHE_REF reads the pull-request-only github.head_ref"},
		{"toolchain-image job gated on pull_request", "ti",
			"github.event_name == 'push' ||", "github.event_name == 'pull_request' ||",
			"toolchain-image.yml job"},
		{"toolchain-image not on push", "ti", "  push:\n    branches: [main]\n", "  pull_request:\n    branches: [main]\n",
			"toolchain-image.yml: on: push does not cover main"},
		{"script keyed on GITHUB_HEAD_REF", "script", "  pull)\n", "  pull)\n    : \"${GITHUB_HEAD_REF:?}\"\n",
			"ci-image-cache.sh reads the pull-request-only GITHUB_HEAD_REF"},
		{"CI_PUBLISH on pull_request", "ci",
			"CI_PUBLISH: ${{ github.event_name == 'push' &&", "CI_PUBLISH: ${{ github.event_name == 'pull_request' &&",
			"env CI_PUBLISH is not true"},
		{"integration_paths false off a PR", "ci",
			"docs_only=false lint_gates=true integration_paths=true\n", "docs_only=false lint_gates=true integration_paths=false\n",
			"integration_paths is false on a push"},
		{"integration limited to pull_request", "ci",
			"verdict == 'run' && needs.preflight.outputs.integration_paths != 'false' && !contains(needs.preflight.outputs.mq_skip, ',integration,') }}",
			"verdict == 'run' && needs.preflight.outputs.integration_paths != 'false' && !contains(needs.preflight.outputs.mq_skip, ',integration,') && github.event_name == 'pull_request' }}",
			"integration job"},
		// v1.85: ci-images retired; lint is the consumer the push check reads.
		{"lint draft gate needs a PR payload", "ci",
			"needs.toolchain.result) && needs.preflight.outputs.verdict == 'run' }}",
			"needs.toolchain.result) && github.event.pull_request.draft == 'false' && needs.preflight.outputs.verdict == 'run' }}",
			"job lint if:"},
		{"CI Gate draft skip without the PR test", "ci",
			"&& !(github.event_name == 'pull_request' && vars.CI_MERGE_QUEUE == 'true'",
			"&& github.event_name == 'pull_request' && !(vars.CI_MERGE_QUEUE == 'true'",
			"CI Gate job"},
		{"preflight placed by the pull request", "ci",
			"    runs-on: " + preflightRunsOn + "   # a light job\n",
			"    runs-on: ${{ github.event_name == 'pull_request' && 'ubuntu-latest' || 'self-hosted' }}\n",
			"preflight runs-on is not the v1.95.0 placement"},
	}
	if got := pushEventProblems([]byte(ci), []byte(ti), []byte(script), t.TempDir()); len(got) != 0 {
		t.Fatalf("unmutated workflows: %s", strings.Join(got, "; "))
	}
	for _, c := range cases {
		files := map[string]string{"ci": ci, "ti": ti, "script": script}
		if !strings.Contains(files[c.file], c.old) {
			t.Fatalf("%s: %s lacks %q", c.name, c.file, c.old)
		}
		files[c.file] = strings.Replace(files[c.file], c.old, c.new, 1)
		got := strings.Join(pushEventProblems([]byte(files["ci"]), []byte(files["ti"]), []byte(files["script"]), t.TempDir()), "; ")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: problems %q lack %q", c.name, got, c.want)
		}
	}
}
