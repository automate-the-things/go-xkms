package buildgates

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// nestedModuleJob runs the nested modules' suites. #2837 split it from one
// 33-minute job into a matrix: one leg per module, and xkey in package
// groups, so each leg finishes in about ten minutes.
const nestedModuleJob = "nested-module-test"

// nestedModuleProofPrefix is the prefix every leg's name carries, so the
// legs read as one job in CI Gate and in the run summary. The job is not an
// MQ_PROOF_JOBS key: a pull request run scopes its legs.
const nestedModuleProofPrefix = "Nested Module Tests ("

// nestedModuleModules are the modules the job tests, each by at least one leg.
var nestedModuleModules = []string{"sdk/go", "web/desktop", "xkey"}

// nestedModuleBaseline is every go test and go vet command the single
// nested-module-test job ran before #2837, in the shell a leg uses. The legs
// together must run each of its (module, command, flags, package) once: no
// package dropped, none run twice, no flag changed. A suite added to or
// removed from the job is added to or removed from this list with it.
const nestedModuleBaseline = `
cd sdk/go
go test -race -timeout 60m -v -tags codec_json ./...
cd web/desktop
go test -race -timeout 60m -v ./...
cd xkey
go test -race -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/core-1.out -v -tags "codec_json tpm_simulator" ./internal/lifecycle/... ./pkg/phone/... ./pkg/pairing/...
go test -race -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/core-2.out -v -tags codec_json ./pkg/oath/...
go test -race -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/pkg.out -tags "codec_json tpm_simulator" -count=1 \
  ./pkg/agent ./pkg/audit ./pkg/backendregistry ./pkg/backup \
  ./pkg/ccid ./pkg/cdp ./pkg/config ./pkg/gadget \
  ./pkg/gui ./pkg/gui/events ./pkg/ipc ./pkg/keyboard ./pkg/luks \
  ./pkg/nativemsg ./pkg/notify ./pkg/nssdb \
  ./pkg/oidc/aws ./pkg/oidc/handlers \
  ./pkg/pwimport ./pkg/qrgen ./pkg/qrscan ./pkg/secretservice \
  ./pkg/serverregistry ./pkg/shellquote ./pkg/sshlocal ./pkg/sshstore ./pkg/sync \
  ./pkg/tokenstore ./pkg/usb ./pkg/xhome
go test -race -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/cmd.out -tags "codec_json tpm_simulator" -count=1 \
  ./cmd/e2eprobe ./cmd/xkey ./cmd/xkey/cmd
go test -race -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/cmd-ble.out -tags "ble codec_json tpm_simulator" -count=1 ./cmd/xkey/cmd ./pkg/gui/services
go vet -tags ble ./...
go test -race -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/core-3.out -tags ble ./pkg/phone/ -count=1
go test -timeout 60m -covermode=atomic -coverprofile=build/coverage/ci/core-4.out ./pkg/attestation/... -count=1
`

// nestedModuleJobSpec is the part of a ci.yml job this test reads.
type nestedModuleJobSpec struct {
	Name            string `yaml:"name"`
	ContinueOnError any    `yaml:"continue-on-error"`
	Strategy        struct {
		FailFast *bool `yaml:"fail-fast"`
		Matrix   struct {
			Include []map[string]string `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []struct {
		If              string            `yaml:"if"`
		Env             map[string]string `yaml:"env"`
		Run             string            `yaml:"run"`
		ContinueOnError any               `yaml:"continue-on-error"`
	} `yaml:"steps"`
}

// shellFields splits a command line on blanks, keeping a double-quoted
// string as one field without its quotes.
func shellFields(line string) ([]string, error) {
	var fields []string
	var cur strings.Builder
	inQuote, have := false, false
	for _, r := range line {
		switch {
		case r == '"':
			inQuote, have = !inQuote, true
		case (r == ' ' || r == '\t') && !inQuote:
			if have {
				fields = append(fields, cur.String())
				cur.Reset()
				have = false
			}
		default:
			cur.WriteRune(r)
			have = true
		}
	}
	if inQuote {
		return nil, fmt.Errorf("unterminated quote in %q", line)
	}
	if have {
		fields = append(fields, cur.String())
	}
	return fields, nil
}

// nestedModuleInvocations reads a leg's shell, `cd <module>` lines and go
// test / go vet lines only, into one key per package: module, command,
// sorted flags (tags sorted) and package. Any other line is an error, so a
// leg cannot hide a suite behind `|| true`, a skip or a loop.
func nestedModuleInvocations(run string) (keys, modules []string, err error) {
	joined := strings.ReplaceAll(run, "\\\n", " ")
	module := ""
	for _, raw := range strings.Split(joined, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields, ferr := shellFields(line)
		if ferr != nil {
			return nil, nil, ferr
		}
		if fields[0] == "cd" {
			if len(fields) != 2 {
				return nil, nil, fmt.Errorf("line %q: want `cd <module>` alone", line)
			}
			module = fields[1]
			if !slices.Contains(modules, module) {
				modules = append(modules, module)
			}
			continue
		}
		if len(fields) < 3 || fields[0] != "go" || (fields[1] != "test" && fields[1] != "vet") {
			return nil, nil, fmt.Errorf("line %q is neither `cd <module>` nor a go test or go vet command", line)
		}
		if module == "" {
			return nil, nil, fmt.Errorf("line %q runs before any `cd <module>`", line)
		}
		var flags, pkgs []string
		for i := 2; i < len(fields); i++ {
			f := fields[i]
			switch {
			case f == "-timeout" || f == "-tags":
				if i+1 >= len(fields) {
					return nil, nil, fmt.Errorf("line %q: %s has no value", line, f)
				}
				v := fields[i+1]
				if f == "-tags" {
					tags := strings.FieldsFunc(v, func(r rune) bool { return r == ' ' || r == ',' })
					sort.Strings(tags)
					v = strings.Join(tags, ",")
				}
				flags = append(flags, f+"="+v)
				i++
			case strings.HasPrefix(f, "-coverprofile="):
				// Each leg names its own profile (xkey_coverage_test.go
				// holds them apart), so the file is not part of the key:
				// a package moved between legs still reads as one command.
				flags = append(flags, "-coverprofile")
			case strings.HasPrefix(f, "-"):
				flags = append(flags, f)
			case strings.HasPrefix(f, "./"):
				pkgs = append(pkgs, f)
			default:
				return nil, nil, fmt.Errorf("line %q: unexpected argument %q", line, f)
			}
		}
		if len(pkgs) == 0 {
			return nil, nil, fmt.Errorf("line %q names no package", line)
		}
		sort.Strings(flags)
		for _, p := range pkgs {
			keys = append(keys, fmt.Sprintf("%s: go %s %s %s", module, fields[1], strings.Join(flags, " "), p))
		}
	}
	return keys, modules, nil
}

// nestedModuleLegProblems compares the legs' commands with the baseline:
// every baseline key run by exactly one leg, nothing else run, and every
// nested module tested.
func nestedModuleLegProblems(legs []map[string]string) []string {
	var problems []string
	base, _, err := nestedModuleInvocations(nestedModuleBaseline)
	if err != nil {
		return []string{"baseline: " + err.Error()}
	}
	if len(legs) < 2 {
		problems = append(problems, fmt.Sprintf("%s has %d matrix legs, want one per module", nestedModuleJob, len(legs)))
	}
	ran := map[string][]string{}
	var covered []string
	names := map[string]bool{}
	for i, leg := range legs {
		name := leg["leg"]
		if name == "" {
			problems = append(problems, fmt.Sprintf("leg %d has no name", i))
		} else if names[name] {
			problems = append(problems, fmt.Sprintf("leg %q appears twice", name))
		}
		names[name] = true
		keys, modules, err := nestedModuleInvocations(leg["run"])
		if err != nil {
			problems = append(problems, fmt.Sprintf("leg %q: %v", name, err))
			continue
		}
		if len(keys) == 0 {
			problems = append(problems, fmt.Sprintf("leg %q runs no go test", name))
		}
		for _, k := range keys {
			ran[k] = append(ran[k], name)
		}
		covered = append(covered, modules...)
	}
	for _, k := range base {
		switch n := len(ran[k]); {
		case n == 0:
			problems = append(problems, fmt.Sprintf("no leg runs %q", k))
		case n > 1:
			problems = append(problems, fmt.Sprintf("%q runs in %d legs %q, want one", k, n, ran[k]))
		}
	}
	extra := make([]string, 0)
	for k := range ran {
		if !slices.Contains(base, k) {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		problems = append(problems, fmt.Sprintf("leg %q runs %q, which the job did not: add it to nestedModuleBaseline with the change", ran[k][0], k))
	}
	for _, m := range nestedModuleModules {
		if !slices.Contains(covered, m) {
			problems = append(problems, fmt.Sprintf("no leg tests module %s", m))
		}
	}
	return problems
}

func readNestedModuleJob(t *testing.T) (nestedModuleJobSpec, workflow) {
	t.Helper()
	data, err := os.ReadFile(ciWorkflow)
	if err != nil {
		t.Fatalf("read %s: %v", ciWorkflow, err)
	}
	var raw struct {
		Jobs map[string]yaml.Node `yaml:"jobs"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatalf("parse %s: %v", ciWorkflow, err)
	}
	node, ok := raw.Jobs[nestedModuleJob]
	if !ok {
		t.Fatalf("%s has no %s job", ciWorkflow, nestedModuleJob)
	}
	var spec nestedModuleJobSpec
	if err := node.Decode(&spec); err != nil {
		t.Fatalf("decode %s: %v", nestedModuleJob, err)
	}
	return spec, parseWorkflow(t, data)
}

// TestNestedModuleLegsRunTheSingleJobsSuites (#2837): the nested-module-test
// legs together run every suite the single job ran, each once, over sdk/go,
// web/desktop and xkey, and both the toolchain-image and the native step run
// the leg's own shell.
func TestNestedModuleLegsRunTheSingleJobsSuites(t *testing.T) {
	spec, _ := readNestedModuleJob(t)
	for _, p := range nestedModuleLegProblems(spec.Strategy.Matrix.Include) {
		t.Error(p)
	}

	var hosted, native int
	for _, step := range spec.Steps {
		if strings.Contains(step.Run, "go test") || strings.Contains(step.Run, "go vet") {
			t.Errorf("a %s step runs go itself, outside the legs: %q", nestedModuleJob, step.Run)
		}
		if collapse(step.Env["LEG_RUN"]) != "${{ matrix.run }}" {
			continue
		}
		if !strings.Contains(step.Run, `$LEG_RUN"`) {
			t.Errorf("a %s step takes LEG_RUN but does not run it: %q", nestedModuleJob, step.Run)
			continue
		}
		switch {
		case strings.Contains(step.If, "'github-hosted'") && strings.Contains(step.Run, "scripts/in-toolchain-image.sh"):
			hosted++
		case strings.Contains(step.If, "'self-hosted'"):
			native++
		}
	}
	if hosted != 1 || native != 1 {
		t.Errorf("%s runs the leg's shell in %d toolchain-image and %d native steps, want one of each", nestedModuleJob, hosted, native)
	}
}

// TestNestedModuleLegsAreEachRequired (#2837): CI Gate requires every leg.
// The gate reads needs.nested-module-test.result, which is success only when
// every leg succeeded, so the job must stay in its needs and checks, no leg
// may be allowed to fail, and the merge queue proof must match every leg.
func TestNestedModuleLegsAreEachRequired(t *testing.T) {
	spec, wf := readNestedModuleJob(t)

	gate, ok := wf.Jobs[gateJob]
	if !ok {
		t.Fatalf("no %s job", gateJob)
	}
	if !slices.Contains(gate.Needs, nestedModuleJob) {
		t.Errorf("%s is not in %s needs", nestedModuleJob, gateJob)
	}
	tiers, _ := gateTiers(gate)
	if tiers[nestedModuleJob] != "full" {
		t.Errorf("%s checks %s as %q, want full", gateJob, nestedModuleJob, tiers[nestedModuleJob])
	}

	if spec.ContinueOnError != nil {
		t.Errorf("%s sets continue-on-error, so a failing leg would not fail the gate", nestedModuleJob)
	}
	for _, step := range spec.Steps {
		if step.ContinueOnError != nil {
			t.Errorf("a %s step sets continue-on-error: %q", nestedModuleJob, step.Run)
		}
	}
	if spec.Strategy.FailFast == nil || *spec.Strategy.FailFast {
		t.Errorf("%s strategy.fail-fast is not false: one failing leg would cancel the others' results", nestedModuleJob)
	}
	if !strings.HasPrefix(spec.Name, nestedModuleProofPrefix) || !strings.Contains(spec.Name, "${{ matrix.leg }}") {
		t.Errorf("%s name %q must start %q and name ${{ matrix.leg }}", nestedModuleJob, spec.Name, nestedModuleProofPrefix)
	}

	// A pull request run scopes the legs (scripts/nested-module-scope.sh), so
	// its green result proves nothing for the merge queue: MQ_PROOF_JOBS must
	// not name the job, and the merge_group run runs every leg
	// (mq_proof_jobs_test.go holds the general rule).
	for _, j := range wf.Jobs {
		for _, step := range j.Steps {
			for _, line := range strings.Split(step.Env["MQ_PROOF_JOBS"], "\n") {
				if key, _, ok := strings.Cut(strings.TrimSpace(line), "="); ok && key == nestedModuleJob {
					t.Errorf("MQ_PROOF_JOBS names %s, whose pull request run is scoped: a merge_group run could skip legs that never ran", nestedModuleJob)
				}
			}
		}
	}
}

// TestNestedModuleLegProblemsCatchEachGap: the comparison reports a dropped
// package, a package run twice, a changed flag, an unlisted command and a
// module no leg tests.
func TestNestedModuleLegProblemsCatchEachGap(t *testing.T) {
	spec, _ := readNestedModuleJob(t)
	legs := spec.Strategy.Matrix.Include
	if p := nestedModuleLegProblems(legs); len(p) != 0 {
		t.Fatalf("ci.yml legs report %q", p)
	}
	edit := func(name, old, repl string) []map[string]string {
		t.Helper()
		out := make([]map[string]string, 0, len(legs))
		found := false
		for _, leg := range legs {
			c := map[string]string{}
			for k, v := range leg {
				c[k] = v
			}
			if leg["leg"] == name && strings.Contains(leg["run"], old) {
				c["run"] = strings.Replace(leg["run"], old, repl, 1)
				found = true
			}
			out = append(out, c)
		}
		if !found {
			t.Fatalf("no leg %q holds %q", name, old)
		}
		return out
	}
	cases := []struct {
		name string
		legs []map[string]string
		want string
	}{
		{"package dropped", edit("xkey pkg", " ./pkg/xhome", ""), `no leg runs "xkey: go test -count=1 -covermode=atomic -coverprofile -race -tags=codec_json,tpm_simulator -timeout=60m ./pkg/xhome"`},
		{"package in two legs", edit("xkey cmd", "./cmd/e2eprobe ./cmd/xkey ./cmd/xkey/cmd", "./cmd/e2eprobe ./cmd/xkey ./cmd/xkey/cmd ./pkg/xhome"), "./pkg/xhome\" runs in"},
		{"tag dropped", edit("xkey core", `-tags "codec_json tpm_simulator" ./internal`, `-tags codec_json ./internal`), "no leg runs \"xkey: go test -covermode=atomic -coverprofile -race -tags=codec_json,tpm_simulator -timeout=60m -v ./internal/lifecycle/...\""},
		{"test skipped", edit("sdk/go", "-tags codec_json ./...", "-tags codec_json -skip TestX ./..."), "unexpected argument"},
		{"failure ignored", edit("web/desktop", "./...", "./... || true"), "unexpected argument"},
		{"module dropped", slices.DeleteFunc(slices.Clone(legs), func(l map[string]string) bool { return l["leg"] == "web/desktop" }), "no leg tests module web/desktop"},
		{"other shell", edit("xkey core", "go vet -tags ble ./...", "for p in a b; do go vet $p; done"), "neither `cd <module>` nor"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			problems := nestedModuleLegProblems(tc.legs)
			for _, p := range problems {
				if strings.Contains(p, tc.want) {
					return
				}
			}
			t.Fatalf("want a problem containing %q, got %q", tc.want, problems)
		})
	}
}
