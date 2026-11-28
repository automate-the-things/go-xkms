package buildgates

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// DS-8215 (Company Agent m2460, InfoSec W-1): the coverage shards and
// Integration run Docker, so on github.com they run on GitHub-hosted runners,
// for every event: a push to main and a pull request from this repository
// included. The tests below evaluate each job's runs-on expression for each
// event; they do not look for a label in its text.

const (
	runnerRepository = "jeremyhahn/go-xkms"
	runnerGitHub     = "https://github.com"
	runnerOtherForge = "https://git.example.test"
	// runnerScheduleIf is the v1.34 clause that keeps a job off a run unless
	// the preflight job's verdict is `run`.
	runnerScheduleIf = "needs.preflight.outputs.verdict == 'run'"
)

var (
	// dockerJobs are the jobs that run Docker.
	dockerJobs = []string{"coverage", "integration"}
	// poolJobs are the Docker jobs main (ci-template v1.48, #2346, rulings
	// 999 and 1024) routes by the preflight's runner_docker output on
	// github.com: ubuntu-latest, or bigdiskDockerLabels when the preflight
	// reports the hosted pool full, whatever the event. They replace the
	// ruling 442 same-repository split. The coverage shards stay hosted.
	poolJobs            = []string{"integration"}
	bigdiskDockerLabels = []string{"self-hosted", "linux", "x64", "bigdisk-docker"}
	hostedLabels        = []string{"ubuntu-latest"}
	// otherForgeLabels is what both jobs select off github.com.
	otherForgeLabels = []string{"bigdisk"}
	// unhostedRunsOn are the spellings, in lower case, that a runs-on needs to
	// name a runner GitHub does not host.
	unhostedRunsOn = []string{"self-hosted", "fromjson"}
)

type runnerWorkflow struct {
	On   yaml.Node            `yaml:"on"`
	Jobs map[string]runnerJob `yaml:"jobs"`
}

type runnerJob struct {
	RunsOn yaml.Node `yaml:"runs-on"`
	Needs  needsList `yaml:"needs"`
	If     string    `yaml:"if"`
}

func parseRunnerWorkflow(t *testing.T, data []byte) runnerWorkflow {
	t.Helper()
	var wf runnerWorkflow
	if err := yaml.Unmarshal(data, &wf); err != nil {
		t.Fatalf("parse workflow: %v", err)
	}
	return wf
}

func readRunnerWorkflow(t *testing.T) runnerWorkflow {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	return parseRunnerWorkflow(t, data)
}

// runnerEvent is the part of the github context a runs-on expression reads.
type runnerEvent struct {
	serverURL string
	eventName string
	ref       string
	headRepo  string
}

func (e runnerEvent) context() map[string]string {
	return map[string]string{
		"github.server_url": e.serverURL,
		"github.event_name": e.eventName,
		"github.ref":        e.ref,
		"github.repository": runnerRepository,
		"github.event.pull_request.head.repo.full_name": e.headRepo,
	}
}

type exprToken struct {
	kind string // "string", "name" or the operator itself
	text string
}

// lexExpr splits an expression into string literals, names and the operators
// ==, !=, &&, ||, ( and ). Any other character is an error.
func lexExpr(src string) ([]exprToken, error) {
	var toks []exprToken
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case c == '(' || c == ')':
			toks = append(toks, exprToken{kind: string(c)})
			i++
		case strings.HasPrefix(src[i:], "=="), strings.HasPrefix(src[i:], "!="),
			strings.HasPrefix(src[i:], "&&"), strings.HasPrefix(src[i:], "||"):
			toks = append(toks, exprToken{kind: src[i : i+2]})
			i += 2
		case c == '\'':
			var b strings.Builder
			j := i + 1
			for {
				if j >= len(src) {
					return nil, fmt.Errorf("unterminated string at offset %d", i)
				}
				if src[j] == '\'' {
					if j+1 < len(src) && src[j+1] == '\'' {
						b.WriteByte('\'')
						j += 2
						continue
					}
					break
				}
				b.WriteByte(src[j])
				j++
			}
			toks = append(toks, exprToken{kind: "string", text: b.String()})
			i = j + 1
		case isNameByte(c) && (c < '0' || c > '9'):
			j := i
			for j < len(src) && (isNameByte(src[j]) || src[j] == '.') {
				j++
			}
			toks = append(toks, exprToken{kind: "name", text: src[i:j]})
			i = j
		default:
			return nil, fmt.Errorf("unexpected character %q at offset %d", c, i)
		}
	}
	return toks, nil
}

func isNameByte(c byte) bool {
	return c == '_' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

// exprParser evaluates the subset of the Actions expression language a
// runs-on line may use: string literals, context names, ==, !=, &&, ||,
// parentheses and fromJSON of a literal string array. A value is a string, a
// bool or a []string. Both sides of && and || are evaluated, so an error in
// the branch an event does not take is still an error.
type exprParser struct {
	toks []exprToken
	pos  int
	ctx  map[string]string
}

func (p *exprParser) peek() string {
	if p.pos < len(p.toks) {
		return p.toks[p.pos].kind
	}
	return ""
}

func (p *exprParser) expect(kind string) (exprToken, error) {
	if p.peek() != kind {
		return exprToken{}, fmt.Errorf("token %d: want %s, got %q", p.pos, kind, p.peek())
	}
	p.pos++
	return p.toks[p.pos-1], nil
}

func exprTruthy(v any) bool {
	switch x := v.(type) {
	case string:
		return x != ""
	case bool:
		return x
	}
	return true
}

func (p *exprParser) or() (any, error) {
	l, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek() == "||" {
		p.pos++
		r, err := p.and()
		if err != nil {
			return nil, err
		}
		if !exprTruthy(l) {
			l = r
		}
	}
	return l, nil
}

func (p *exprParser) and() (any, error) {
	l, err := p.compare()
	if err != nil {
		return nil, err
	}
	for p.peek() == "&&" {
		p.pos++
		r, err := p.compare()
		if err != nil {
			return nil, err
		}
		if exprTruthy(l) {
			l = r
		}
	}
	return l, nil
}

func (p *exprParser) compare() (any, error) {
	l, err := p.primary()
	if err != nil {
		return nil, err
	}
	op := p.peek()
	if op != "==" && op != "!=" {
		return l, nil
	}
	p.pos++
	r, err := p.primary()
	if err != nil {
		return nil, err
	}
	ls, lok := l.(string)
	rs, rok := r.(string)
	if !lok || !rok {
		return nil, fmt.Errorf("token %d: %s compares %T with %T, want two strings", p.pos, op, l, r)
	}
	// The expression language compares strings without regard to case.
	return strings.EqualFold(ls, rs) == (op == "=="), nil
}

func (p *exprParser) primary() (any, error) {
	switch p.peek() {
	case "string":
		p.pos++
		return p.toks[p.pos-1].text, nil
	case "(":
		p.pos++
		v, err := p.or()
		if err != nil {
			return nil, err
		}
		if _, err := p.expect(")"); err != nil {
			return nil, err
		}
		return v, nil
	case "name":
		name := p.toks[p.pos].text
		p.pos++
		if name == "fromJSON" {
			if _, err := p.expect("("); err != nil {
				return nil, err
			}
			// The argument is a string literal or a context value such as
			// needs.preflight.outputs.runner_docker (main's #2346 routing).
			arg, err := p.or()
			if err != nil {
				return nil, err
			}
			if _, err := p.expect(")"); err != nil {
				return nil, err
			}
			text, ok := arg.(string)
			if !ok {
				return nil, fmt.Errorf("fromJSON(%#v): argument is not a string", arg)
			}
			var labels []string
			if err := json.Unmarshal([]byte(text), &labels); err != nil || labels == nil {
				return nil, fmt.Errorf("fromJSON(%q): not a string array (%v)", text, err)
			}
			return labels, nil
		}
		v, ok := p.ctx[name]
		if !ok {
			return nil, fmt.Errorf("unknown name %q", name)
		}
		return v, nil
	}
	return nil, fmt.Errorf("token %d: unexpected %q", p.pos, p.peek())
}

// runsOnLabels evaluates a runs-on scalar for one event and returns the
// runner labels it selects.
func runsOnLabels(runsOn string, ev runnerEvent) ([]string, error) {
	return runsOnLabelsPool(runsOn, ev, "")
}

// preflightRunnerDocker is the preflight output a pool job's runs-on reads
// (ci-template v1.48 / #2346): the runs-on JSON of the Docker runner pool.
const preflightRunnerDocker = "needs.preflight.outputs.runner_docker"

// preflightRunnerIntegration is the preflight output main's v1.60 runner
// rule (#2434) gives the integration job alone.
const preflightRunnerIntegration = "needs.preflight.outputs.runner_integration"

// runnerIntegrationLabels is main's runner_integration rule on github.com,
// whatever the pool balance: bigdisk-docker for a push to main or a
// same-repository pull request, the hosted default for a fork and for an
// event the self-hosted runners refuse. TestCIRunnerSelection covers the
// preflight script that computes it.
func runnerIntegrationLabels(ev runnerEvent) []string {
	switch {
	case ev.eventName == "push" && ev.ref == "refs/heads/main":
		return bigdiskDockerLabels
	case ev.eventName == "pull_request" && ev.headRepo == runnerRepository:
		return bigdiskDockerLabels
	default:
		return hostedLabels
	}
}

// runsOnLabelsPool evaluates runsOn as runsOnLabels does, with the
// preflight's runner_docker output set to runnerDocker when it is not empty.
func runsOnLabelsPool(runsOn string, ev runnerEvent, runnerDocker string) ([]string, error) {
	if !strings.Contains(runsOn, "${{") {
		return []string{runsOn}, nil
	}
	body, ok := strings.CutPrefix(runsOn, "${{")
	if ok {
		body, ok = strings.CutSuffix(body, "}}")
	}
	if !ok || strings.Contains(body, "${{") || strings.Contains(body, "}}") {
		return nil, fmt.Errorf("runs-on %q is not one ${{ }} expression", runsOn)
	}
	toks, err := lexExpr(body)
	if err != nil {
		return nil, err
	}
	ctx := ev.context()
	if runnerDocker != "" {
		ctx[preflightRunnerDocker] = runnerDocker
		b, err := json.Marshal(runnerIntegrationLabels(ev))
		if err != nil {
			return nil, err
		}
		ctx[preflightRunnerIntegration] = string(b)
	}
	p := &exprParser{toks: toks, ctx: ctx}
	v, err := p.or()
	if err != nil {
		return nil, err
	}
	if p.pos != len(toks) {
		return nil, fmt.Errorf("token %d: unexpected %q after the expression", p.pos, p.peek())
	}
	switch x := v.(type) {
	case string:
		if x != "" {
			return []string{x}, nil
		}
	case []string:
		if len(x) > 0 {
			return x, nil
		}
	}
	return nil, fmt.Errorf("runs-on evaluates to %#v, not a runner label or a label list", v)
}

// workflowTriggers lists the events of the workflow's on: block.
func workflowTriggers(on yaml.Node) []string {
	var events []string
	switch on.Kind {
	case yaml.ScalarNode:
		events = append(events, on.Value)
	case yaml.SequenceNode:
		for _, n := range on.Content {
			events = append(events, n.Value)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(on.Content); i += 2 {
			events = append(events, on.Content[i].Value)
		}
	}
	return events
}

func TestCIDockerJobs_BigdiskForSameRepositoryHostedOtherwise(t *testing.T) {
	wf := readRunnerWorkflow(t)
	// Main's #2346 routing does not split by event: a pool job follows the
	// preflight's runner_docker on github.com, every Docker job runs on
	// otherForgeLabels elsewhere. The events below (same-repository and fork
	// pull requests, pushes, schedule, dispatch) prove no event changes that.
	cases := []struct {
		name string
		ev   runnerEvent
	}{
		{"github.com push to main", runnerEvent{runnerGitHub, "push", "refs/heads/main", ""}},
		{"github.com same-repo PR", runnerEvent{runnerGitHub, "pull_request", "refs/pull/7/merge", runnerRepository}},
		{"github.com fork PR", runnerEvent{runnerGitHub, "pull_request", "refs/pull/7/merge", "mallory/go-xkms"}},
		{"github.com PR with an empty head repository", runnerEvent{runnerGitHub, "pull_request", "refs/pull/7/merge", ""}},
		{"github.com push to refs/heads/main-x", runnerEvent{runnerGitHub, "push", "refs/heads/main-x", ""}},
		{"github.com push to refs/tags/main", runnerEvent{runnerGitHub, "push", "refs/tags/main", ""}},
		{"github.com workflow_dispatch", runnerEvent{runnerGitHub, "workflow_dispatch", "refs/heads/main", ""}},
		{"github.com schedule", runnerEvent{runnerGitHub, "schedule", "refs/heads/main", ""}},
		{"another forge push to main", runnerEvent{runnerOtherForge, "push", "refs/heads/main", ""}},
		{"another forge same-repo PR", runnerEvent{runnerOtherForge, "pull_request", "refs/pull/7/head", runnerRepository}},
		{"another forge fork PR", runnerEvent{runnerOtherForge, "pull_request", "refs/pull/7/head", "mallory/go-xkms"}},
		{"another forge workflow_dispatch", runnerEvent{runnerOtherForge, "workflow_dispatch", "refs/heads/main", ""}},
		{"another forge schedule", runnerEvent{runnerOtherForge, "schedule", "refs/heads/main", ""}},
	}
	// pools are the preflight's runner_docker states: the hosted pool has
	// room, or it is full and the run overflows to the bigdisk-docker pool.
	pools := []struct {
		name   string
		labels []string
	}{
		{"hosted pool", hostedLabels},
		{"hosted pool full", bigdiskDockerLabels},
	}
	for _, name := range dockerJobs {
		j, ok := wf.Jobs[name]
		if !ok {
			t.Errorf("%s: no such job", name)
			continue
		}
		if j.RunsOn.Kind != yaml.ScalarNode {
			t.Errorf("%s: runs-on is not a scalar", name)
			continue
		}
		pool := slices.Contains(poolJobs, name)
		if !pool {
			for _, word := range unhostedRunsOn {
				if strings.Contains(strings.ToLower(j.RunsOn.Value), word) {
					t.Errorf("%s: runs-on %q contains %q", name, j.RunsOn.Value, word)
				}
			}
		}
		for _, ps := range pools {
			runnerDocker := ""
			if pool {
				b, err := json.Marshal(ps.labels)
				if err != nil {
					t.Fatal(err)
				}
				runnerDocker = string(b)
			}
			for _, tc := range cases {
				var want []string
				switch {
				case tc.ev.serverURL != runnerGitHub:
					want = otherForgeLabels
				case name == "integration":
					want = runnerIntegrationLabels(tc.ev)
				case pool:
					want = ps.labels
				default:
					want = hostedLabels
				}
				t.Run(name+"/"+ps.name+"/"+tc.name, func(t *testing.T) {
					got, err := runsOnLabelsPool(j.RunsOn.Value, tc.ev, runnerDocker)
					if err != nil {
						t.Fatalf("evaluate runs-on: %v", err)
					}
					if !slices.Equal(got, want) {
						t.Errorf("runs on %v, want %v", got, want)
					}
				})
			}
		}
	}
}

func TestCIDockerJobs_KeepTheScheduleGuardAndTheTriggers(t *testing.T) {
	wf := readRunnerWorkflow(t)
	if slices.Contains(workflowTriggers(wf.On), "pull_request_target") {
		t.Error("the workflow triggers on pull_request_target, which runs a fork's PR with this repository's token")
	}
	for _, name := range dockerJobs {
		j, ok := wf.Jobs[name]
		if !ok {
			t.Errorf("%s: no such job", name)
			continue
		}
		if !slices.Contains(j.Needs, scheduleGuardJob) {
			t.Errorf("%s: needs %v, want %s among them", name, []string(j.Needs), scheduleGuardJob)
		}
		if !strings.Contains(j.If, runnerScheduleIf) {
			t.Errorf("%s: if %q lacks %q", name, j.If, runnerScheduleIf)
		}
	}
}

// TestCIDockerJobs_EvaluatorCanFail proves the evaluator rejects what it does
// not know instead of reading it as a pass.
func TestCIDockerJobs_EvaluatorCanFail(t *testing.T) {
	ev := runnerEvent{runnerGitHub, "push", "refs/heads/main", ""}
	for _, tc := range []struct{ name, runsOn string }{
		{"unknown context", "${{ github.actor == 'x' && 'a' || 'ubuntu-latest' }}"},
		{"unknown function", "${{ contains(github.ref, 'main') && 'a' || 'ubuntu-latest' }}"},
		{"negation", "${{ !github.ref && 'a' || 'ubuntu-latest' }}"},
		{"number", "${{ 1 == 1 && 'a' || 'ubuntu-latest' }}"},
		{"fromJSON of a name", "${{ fromJSON(github.ref) }}"},
		{"fromJSON of an object", "${{ fromJSON('{\"a\":1}') }}"},
		{"fromJSON of null", "${{ fromJSON('null') }}"},
		{"array compared", "${{ fromJSON('[\"a\"]') == 'a' && 'b' || 'ubuntu-latest' }}"},
		{"unterminated string", "${{ github.ref == 'refs/heads/main }}"},
		{"unbalanced parenthesis", "${{ (github.ref == 'refs/heads/main' && 'a' || 'ubuntu-latest' }}"},
		{"trailing token", "${{ 'a' 'ubuntu-latest' }}"},
		{"error in the branch not taken", "${{ 'a' || github.actor }}"},
		{"two expressions", "${{ 'a' }}${{ 'x' }}"},
		{"a bool", "${{ github.ref == 'refs/heads/main' }}"},
		{"an empty label", "${{ github.event.pull_request.head.repo.full_name }}"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got, err := runsOnLabels(tc.runsOn, ev); err == nil {
				t.Errorf("runs-on %q evaluates to %v, want an error", tc.runsOn, got)
			}
		})
	}
	for _, tc := range []struct {
		name, runsOn string
		want         []string
	}{
		{"plain label", "ubuntu-latest", []string{"ubuntu-latest"}},
		{"case-insensitive ==", "${{ github.event_name == 'PUSH' && 'a' || 'b' }}", []string{"a"}},
		{"&& binds tighter than ||", "${{ 'a' || 'b' && 'c' }}", []string{"a"}},
		{"quote escape", "${{ 'it''s' }}", []string{"it's"}},
		{"label list", "${{ github.ref != 'x' && fromJSON('[\"a\",\"b\"]') || 'c' }}", []string{"a", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := runsOnLabels(tc.runsOn, ev)
			if err != nil {
				t.Fatalf("evaluate %q: %v", tc.runsOn, err)
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("runs-on %q evaluates to %v, want %v", tc.runsOn, got, tc.want)
			}
		})
	}
}
