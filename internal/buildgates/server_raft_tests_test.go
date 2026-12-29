package buildgates

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The unit runs build pkg/server without the raft tag, so a test behind that
// tag runs only where a job asks for it: `make test-server-raft`, in the raft
// leg of ci.yml's build-raft job. These tests hold the job to that target, and
// the target to every such test.

const (
	serverRaftTarget = "test-server-raft"
	serverRaftJob    = "build-raft"
)

var (
	goTestTagsArg = regexp.MustCompile(`-tags=['"]?([^'"\n]*?)['"]? -`)
	goTestRunArg  = regexp.MustCompile(`-run '([^']*)'`)
)

// raftTestFile is a test file of pkg/server whose build constraint asks for raft.
type raftTestFile struct {
	name  string
	expr  constraint.Expr
	tests []string
}

// raftTestFileOf parses one test file. ok is false when no combination of its
// other tags makes the raft tag needed.
func raftTestFileOf(name string, src []byte) (f raftTestFile, ok bool, err error) {
	parsed, err := parser.ParseFile(token.NewFileSet(), name, src, parser.ParseComments)
	if err != nil {
		return raftTestFile{}, false, err
	}
	for _, group := range parsed.Comments {
		for _, c := range group.List {
			if c.Pos() < parsed.Package && constraint.IsGoBuild(c.Text) {
				if f.expr, err = constraint.Parse(c.Text); err != nil {
					return raftTestFile{}, false, err
				}
			}
		}
	}
	if f.expr == nil || !asksForRaft(f.expr, true) {
		return raftTestFile{}, false, nil
	}
	f.name = name
	for _, d := range parsed.Decls {
		if fn, isFunc := d.(*ast.FuncDecl); isFunc && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") && fn.Name.Name != "TestMain" {
			f.tests = append(f.tests, fn.Name.Name)
		}
	}
	return f, true, nil
}

// asksForRaft reports whether x names the raft tag un-negated.
func asksForRaft(x constraint.Expr, positive bool) bool {
	switch e := x.(type) {
	case *constraint.TagExpr:
		return positive && e.Tag == "raft"
	case *constraint.NotExpr:
		return asksForRaft(e.X, !positive)
	case *constraint.AndExpr:
		return asksForRaft(e.X, positive) || asksForRaft(e.Y, positive)
	case *constraint.OrExpr:
		return asksForRaft(e.X, positive) || asksForRaft(e.Y, positive)
	}
	return false
}

// serverRaftRunProblems reports what the go test line of recipe leaves out of
// the raft tests of pkg/server.
func serverRaftRunProblems(recipe string, files []raftTestFile) []string {
	var line string
	for _, l := range strings.Split(recipe, "\n") {
		if strings.Contains(l, " test ") && strings.Contains(l, "./pkg/server/") {
			line = l
		}
	}
	if line == "" {
		return []string{serverRaftTarget + ": no go test of ./pkg/server/"}
	}
	var problems []string
	for _, flag := range []string{" -race ", " -timeout "} {
		if !strings.Contains(line, flag) {
			problems = append(problems, fmt.Sprintf("%s: go test without%s", serverRaftTarget, strings.TrimRight(flag, " ")))
		}
	}
	tags := goTestTagsArg.FindStringSubmatch(line)
	run := goTestRunArg.FindStringSubmatch(line)
	if tags == nil || run == nil {
		return append(problems, serverRaftTarget+": go test has no -tags or no -run")
	}
	pattern, err := regexp.Compile(run[1])
	if err != nil {
		return append(problems, fmt.Sprintf("%s: -run: %v", serverRaftTarget, err))
	}
	set := strings.FieldsFunc(tags[1], func(r rune) bool { return r == ' ' || r == ',' })
	for _, f := range files {
		if !f.expr.Eval(func(tag string) bool { return slices.Contains(set, tag) || tag == "linux" }) {
			problems = append(problems, fmt.Sprintf("%s: the tags %q leave out %s (%s)", serverRaftTarget, set, f.name, f.expr))
		}
		for _, name := range f.tests {
			if !pattern.MatchString(name) {
				problems = append(problems, fmt.Sprintf("%s: -run leaves out %s of %s", serverRaftTarget, name, f.name))
			}
		}
	}
	return problems
}

// serverRaftEvents are the runs of ci.yml that need the raft tests of
// pkg/server. No green run has proved the tree of any of them: a merge group
// whose tree one has proved may skip the job.
var serverRaftEvents = []struct {
	name string
	ctx  map[string]any
}{
	{"on a ready pull request with ci:full", map[string]any{
		"github.event_name":                       "pull_request",
		"github.ref":                              "refs/pull/1/merge",
		"github.event.pull_request.draft":         false,
		"github.event.pull_request.labels.*.name": pushArray{items: []string{"ci:full"}},
	}},
	{"in a merge group", map[string]any{
		"github.event_name": "merge_group",
		"github.ref":        "refs/heads/gh-readonly-queue/main/pr-1-0",
	}},
	{"on a push to main", map[string]any{
		"github.event_name": "push",
		"github.ref":        "refs/heads/main",
	}},
}

// serverRaftContext is what a raft leg of the job sees in the event on a
// runner of the environment env. toolchain is the result of the job that
// builds the toolchain image, which is skipped when the image exists.
func serverRaftContext(event map[string]any, env, leg, toolchain string) map[string]any {
	return withContext(event, map[string]any{
		"github.server_url":                 "https://github.com",
		"needs.preflight.result":            "success",
		"needs.preflight.outputs.verdict":   "run",
		"needs.preflight.outputs.docs_push": "false",
		"needs.preflight.outputs.mq_skip":   "",
		"needs.toolchain.result":            toolchain,
		"runner.environment":                env,
		"matrix.tags":                       leg,
	})
}

// serverRaftJobProblems reports each event and kind of runner in which the
// build-raft job of ci does not run the target in its raft leg.
func serverRaftJobProblems(ci []byte) []string {
	var wf struct {
		Jobs map[string]struct {
			If       string `yaml:"if"`
			Strategy struct {
				Matrix struct {
					Tags []string `yaml:"tags"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []struct {
				If              string `yaml:"if"`
				Run             string `yaml:"run"`
				ContinueOnError any    `yaml:"continue-on-error"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		return []string{fmt.Sprintf("ci.yml: parse: %v", err)}
	}
	job := wf.Jobs[serverRaftJob]
	call := regexp.MustCompile(`(?m)(^|")[ \t]*make ` + serverRaftTarget + `("|$)`)
	var problems []string
	holds := func(what, cond string, ctx map[string]any) bool {
		v, err := pushEval(cond, ctx)
		if err != nil {
			problems = append(problems, fmt.Sprintf("ci.yml: %s: %s if %q: %v", serverRaftJob, what, cond, err))
			return false
		}
		return pushTruthy(v)
	}
	runs := func(ctx map[string]any, leg string) bool {
		if !slices.Contains(strings.Fields(leg), "raft") || !holds("job", job.If, ctx) {
			return false
		}
		for _, s := range job.Steps {
			if call.MatchString(s.Run) && s.ContinueOnError == nil && holds("step", s.If, ctx) {
				return true
			}
		}
		return false
	}
	for _, event := range serverRaftEvents {
		for _, env := range []string{"github-hosted", "self-hosted"} {
			for _, toolchain := range []string{"success", "skipped"} {
				if !slices.ContainsFunc(job.Strategy.Matrix.Tags, func(leg string) bool {
					return runs(serverRaftContext(event.ctx, env, leg, toolchain), leg)
				}) {
					problems = append(problems, fmt.Sprintf("ci.yml: no raft leg of %s runs make %s %s on a %s runner (toolchain job: %s)",
						serverRaftJob, serverRaftTarget, event.name, env, toolchain))
				}
			}
		}
	}
	return problems
}

func TestServerRaftTestsRunInCI(t *testing.T) {
	server := os.DirFS(filepath.Join(repoRoot, "pkg", "server"))
	names, err := fs.Glob(server, "*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	var files []raftTestFile
	for _, name := range names {
		src, err := fs.ReadFile(server, name)
		if err != nil {
			t.Fatal(err)
		}
		f, ok, err := raftTestFileOf(name, src)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			files = append(files, f)
		}
	}
	if len(files) == 0 {
		t.Fatal("pkg/server has no test file behind the raft tag")
	}
	recipe, err := makeN(serverRaftTarget)
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", serverRaftTarget, err, recipe)
	}
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range append(serverRaftRunProblems(recipe, files), serverRaftJobProblems(ci)...) {
		t.Error(p)
	}
}

func TestServerRaftProblems_CanFail(t *testing.T) {
	const src = "//go:build raft && tpm_simulator\n\npackage server\n\nfunc TestA_One(t *testing.T) {}\n"
	file, ok, err := raftTestFileOf("a_test.go", []byte(src))
	if err != nil || !ok {
		t.Fatalf("raft file: ok %t, err %v", ok, err)
	}
	if _, ok, err := raftTestFileOf("b_test.go", []byte(strings.Replace(src, "raft", "!raft", 1))); err != nil || ok {
		t.Fatalf("file without raft: ok %t, err %v", ok, err)
	}
	const recipe = "go test -v -race -timeout 10m -tags='raft tpm_simulator' -run '^(TestA_)' ./pkg/server/\n"
	const ci = "jobs:\n  build-raft:\n" +
		"    if: ${{ !cancelled() && needs.preflight.result == 'success' && contains(fromJSON('[\"success\",\"skipped\"]'), needs.toolchain.result) && needs.preflight.outputs.docs_push != 'true' && (github.event_name != 'pull_request' || contains(github.event.pull_request.labels.*.name, 'ci:full')) && !github.event.pull_request.draft && !contains(needs.preflight.outputs.mq_skip, ',build-raft,') }}\n" +
		"    strategy:\n      matrix:\n        tags: [\"codec_json\", \"raft codec_json\"]\n    steps:\n" +
		"      - if: ${{ runner.environment == 'github-hosted' && matrix.tags == 'raft codec_json' }}\n        run: scripts/in-toolchain-image.sh \"$I\" \"make test-server-raft\"\n" +
		"      - if: ${{ runner.environment == 'self-hosted' && matrix.tags == 'raft codec_json' }}\n        run: make test-server-raft\n"
	problems := func(recipe, ci string) []string {
		return append(serverRaftRunProblems(recipe, []raftTestFile{file}), serverRaftJobProblems([]byte(ci))...)
	}
	if p := problems(recipe, ci); len(p) != 0 {
		t.Fatalf("good layout: %q", p)
	}
	for name, tc := range map[string]struct{ old, new, want string }{
		"no race":           {" -race", "", "without -race"},
		"no time limit":     {" -timeout 10m", "", "without -timeout"},
		"no raft tag":       {"-tags='raft ", "-tags='", "leave out a_test.go"},
		"another tag gone":  {" tpm_simulator'", "'", "leave out a_test.go"},
		"test not named":    {"TestA_", "TestB_", "leaves out TestA_One"},
		"another package":   {"./pkg/server/", "./pkg/config/", "no go test of"},
		"hosted step gone":  {"\"make test-server-raft\"", "\"true\"", "on a github-hosted runner"},
		"native step gone":  {"run: make test-server-raft", "run: true", "on a self-hosted runner"},
		"step on other leg": {"'self-hosted' && matrix.tags == 'raft codec_json'", "'self-hosted' && matrix.tags == 'codec_json'", "on a self-hosted runner"},
		"raft leg gone":     {", \"raft codec_json\"]", "]", "on a github-hosted runner"},
		"failure let pass":  {"        run: make test-server-raft", "        continue-on-error: true\n        run: make test-server-raft", "on a self-hosted runner"},
		"job gone":          {"  build-raft:", "  other:", "on a github-hosted runner"},
		"no push to main":   {"github.event_name != 'pull_request' ||", "github.event_name == 'merge_group' ||", "on a push to main"},
		"no merge group":    {"github.event_name != 'pull_request' ||", "github.event_name == 'push' ||", "in a merge group"},
		"no ci:full label":  {" || contains(github.event.pull_request.labels.*.name, 'ci:full')", "", "on a ready pull request with ci:full"},
		"another label":     {"'ci:full'", "'ci'", "on a ready pull request with ci:full"},
		"image not rebuilt": {",\"skipped\"", "", "(toolchain job: skipped)"},
		"job switched off":  {"!cancelled()", "false", "on a push to main"},
		"unknown context":   {"!cancelled()", "vars.RAFT != 'off'", "unknown context vars.RAFT"},
	} {
		p := problems(strings.Replace(recipe, tc.old, tc.new, 1), strings.Replace(ci, tc.old, tc.new, 1))
		if !slices.ContainsFunc(p, func(s string) bool { return strings.Contains(s, tc.want) }) {
			t.Errorf("%s: problems %q, want one containing %q", name, p, tc.want)
		}
	}
}
