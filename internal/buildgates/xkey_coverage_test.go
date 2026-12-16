package buildgates

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// SPEC row xkey-ci-coverage: the Nested Module Tests job runs the xkey
// suites with cover profiles and fails when the merged total falls below
// xkey's Makefile COVERAGE_THRESHOLD, read from the Makefile, never copied.

const (
	xkeyCoverJob         = "nested-module-test"
	xkeyTestStepPrefix   = "xkey tests"
	xkeyToolchainStep    = "xkey tests (toolchain image)"
	xkeyThresholdCommand = "make -s -C xkey print-coverage-threshold"
)

var (
	xkeyCoverProfileFlag = regexp.MustCompile(`-coverprofile=(\S+)`)
	xkeyThresholdVar     = regexp.MustCompile(`(?m)^COVERAGE_THRESHOLD\s*:?=\s*(\d+)\s*$`)
	xkeyScriptRef        = regexp.MustCompile(`scripts/[A-Za-z0-9._-]+\.sh`)
)

type xkeyCoverWorkflow struct {
	Jobs map[string]struct {
		Steps []xkeyCoverStep `yaml:"steps"`
	} `yaml:"jobs"`
}

type xkeyCoverStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

// goTestLines joins backslash continuations and returns each `go test`
// command line of a step's script.
func goTestLines(run string) []string {
	joined := strings.ReplaceAll(run, "\\\n", " ")
	var out []string
	for _, line := range strings.Split(joined, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "go test ") {
			out = append(out, line)
		}
	}
	return out
}

// xkeyThreshold returns xkey/Makefile's COVERAGE_THRESHOLD value.
func xkeyThreshold(mk string) string {
	if m := xkeyThresholdVar.FindStringSubmatch(mk); m != nil {
		return m[1]
	}
	return ""
}

// xkeyCoverProblems lists every way the workflow, the xkey Makefile and
// the scripts a gate step calls miss the xkey coverage gate.
func xkeyCoverProblems(wf xkeyCoverWorkflow, mk string, readScript func(string) (string, error)) []string {
	var problems []string
	threshold := xkeyThreshold(mk)
	if threshold == "" {
		problems = append(problems, "xkey/Makefile: no COVERAGE_THRESHOLD := <n>")
	}
	if !regexp.MustCompile(`(?m)^print-coverage-threshold:`).MatchString(mk) ||
		!regexp.MustCompile(`(?m)^print-coverage-threshold:[\s\S]*?\$\(COVERAGE_THRESHOLD\)`).MatchString(mk) {
		problems = append(problems, "xkey/Makefile: no print-coverage-threshold target printing $(COVERAGE_THRESHOLD)")
	}

	job, ok := wf.Jobs[xkeyCoverJob]
	if !ok {
		return append(problems, "ci.yml: no "+xkeyCoverJob+" job")
	}
	sawToolchain := false
	for i, step := range job.Steps {
		if !strings.HasPrefix(step.Name, xkeyTestStepPrefix) {
			continue
		}
		if step.Name == xkeyToolchainStep {
			sawToolchain = true
		}
		lines := goTestLines(step.Run)
		if len(lines) == 0 {
			problems = append(problems, step.Name+": no go test line")
			continue
		}
		dirs := map[string]bool{}
		profiles := map[string]bool{}
		for _, line := range lines {
			m := xkeyCoverProfileFlag.FindStringSubmatch(line)
			if m == nil {
				problems = append(problems, step.Name+": go test line writes no -coverprofile: "+line)
				continue
			}
			if !strings.Contains(line, "-covermode=atomic") {
				problems = append(problems, step.Name+": go test line lacks -covermode=atomic: "+line)
			}
			if profiles[m[1]] {
				problems = append(problems, step.Name+": profile "+m[1]+" written by two go test lines")
			}
			profiles[m[1]] = true
			dirs[path.Dir(m[1])] = true
		}
		if len(dirs) > 1 {
			problems = append(problems, step.Name+": cover profiles spread over more than one directory")
		}
		// scripts/in-toolchain-image.sh runs on a copy of the checkout and
		// copies back only IN_IMAGE_COPY_OUT, so a containerised test step
		// must name the profiles' directory (relative to the root) there, or
		// the gate step finds no profiles.
		if strings.Contains(step.Run, "scripts/in-toolchain-image.sh") {
			for d := range dirs {
				if want := path.Join("xkey", d); step.Env["IN_IMAGE_COPY_OUT"] != want {
					problems = append(problems, step.Name+": env IN_IMAGE_COPY_OUT is '"+step.Env["IN_IMAGE_COPY_OUT"]+"', want '"+want+"' (the profiles stay in the container)")
				}
			}
		}

		gate := xkeyGateStep(job.Steps[i+1:], step.If, dirs)
		if gate == nil {
			problems = append(problems, step.Name+": no following step with the same if: that gates the profiles' directory")
			continue
		}
		text := gate.Run
		for _, ref := range xkeyScriptRef.FindAllString(gate.Run, -1) {
			body, err := readScript(ref)
			if err != nil {
				problems = append(problems, gate.Name+": "+err.Error())
				continue
			}
			text += "\n" + body
		}
		if !strings.Contains(text, xkeyThresholdCommand) {
			problems = append(problems, gate.Name+": threshold not read with "+xkeyThresholdCommand)
		}
		if !strings.Contains(text, "go tool cover -func") {
			problems = append(problems, gate.Name+": no go tool cover -func total")
		}
		copied := gate.Run
		for k, v := range gate.Env {
			copied += "\n" + k + "=" + v
		}
		if strings.Contains(copied, "COVERAGE_THRESHOLD") ||
			(threshold != "" && regexp.MustCompile(`\b`+threshold+`\b`).MatchString(copied)) {
			problems = append(problems, gate.Name+": threshold copied into ci.yml")
		}
	}
	if !sawToolchain {
		problems = append(problems, "ci.yml: no step "+xkeyToolchainStep)
	}
	return problems
}

// xkeyGateStep returns the first step after an xkey test step that runs
// under the same condition and names the profiles' directory.
func xkeyGateStep(rest []xkeyCoverStep, cond string, dirs map[string]bool) *xkeyCoverStep {
	for i := range rest {
		s := &rest[i]
		if strings.HasPrefix(s.Name, xkeyTestStepPrefix) || s.If != cond {
			continue
		}
		for d := range dirs {
			if strings.Contains(s.Run, d) {
				return s
			}
		}
	}
	return nil
}

func readXkeyCoverInputs(t *testing.T) (xkeyCoverWorkflow, string) {
	t.Helper()
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var wf xkeyCoverWorkflow
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		t.Fatal(err)
	}
	mk, err := os.ReadFile(filepath.Join(repoRoot, "xkey", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	return wf, string(mk)
}

func readRepoScript(rel string) (string, error) {
	b, err := os.ReadFile(filepath.Join(repoRoot, filepath.FromSlash(rel)))
	return string(b), err
}

func TestXkeyCIEnforcesCoverageThreshold(t *testing.T) {
	wf, mk := readXkeyCoverInputs(t)
	for _, p := range xkeyCoverProblems(wf, mk, readRepoScript) {
		t.Error(p)
	}
}

// The checker must catch each way the gate can be lost.
func TestXkeyCoverProblems_CanFail(t *testing.T) {
	const mk = "COVERAGE_THRESHOLD := 90\nprint-coverage-threshold:\n\t@echo $(COVERAGE_THRESHOLD)\n"
	script := func(string) (string, error) {
		return "t=$(" + xkeyThresholdCommand + ")\ngo tool cover -func=x | tail -1\n", nil
	}
	good := func() xkeyCoverWorkflow {
		var wf xkeyCoverWorkflow
		_ = yaml.Unmarshal([]byte(`jobs:
  nested-module-test:
    steps:
      - name: xkey tests (toolchain image)
        if: a
        env:
          IN_IMAGE_COPY_OUT: xkey/build/c
        run: |
          scripts/in-toolchain-image.sh img '
          go test -covermode=atomic -coverprofile=build/c/1.out \
            ./pkg/a
          go test -covermode=atomic -coverprofile=build/c/2.out ./pkg/b
          '
      - name: xkey coverage gate
        if: a
        run: scripts/gate.sh build/c
`), &wf)
		return wf
	}
	if p := xkeyCoverProblems(good(), mk, script); len(p) != 0 {
		t.Fatalf("good fixture flagged: %v", p)
	}
	cases := map[string]func(*xkeyCoverWorkflow, *string){
		"no profile": func(wf *xkeyCoverWorkflow, _ *string) {
			j := wf.Jobs[xkeyCoverJob]
			j.Steps[0].Run = strings.Replace(j.Steps[0].Run, "-coverprofile=build/c/2.out", "", 1)
		},
		"no atomic": func(wf *xkeyCoverWorkflow, _ *string) {
			j := wf.Jobs[xkeyCoverJob]
			j.Steps[0].Run = strings.Replace(j.Steps[0].Run, "-covermode=atomic -coverprofile=build/c/1.out", "-coverprofile=build/c/1.out", 1)
		},
		"shared profile": func(wf *xkeyCoverWorkflow, _ *string) {
			j := wf.Jobs[xkeyCoverJob]
			j.Steps[0].Run = strings.Replace(j.Steps[0].Run, "2.out", "1.out", 1)
		},
		"no gate step": func(wf *xkeyCoverWorkflow, _ *string) {
			j := wf.Jobs[xkeyCoverJob]
			j.Steps = j.Steps[:1]
			wf.Jobs[xkeyCoverJob] = j
		},
		"gate under other if": func(wf *xkeyCoverWorkflow, _ *string) {
			wf.Jobs[xkeyCoverJob].Steps[1].If = "b"
		},
		"copied threshold": func(wf *xkeyCoverWorkflow, _ *string) {
			wf.Jobs[xkeyCoverJob].Steps[1].Run = "scripts/gate.sh build/c 90"
		},
		"profiles not copied out": func(wf *xkeyCoverWorkflow, _ *string) {
			wf.Jobs[xkeyCoverJob].Steps[0].Env = nil
		},
		"copied out from elsewhere": func(wf *xkeyCoverWorkflow, _ *string) {
			wf.Jobs[xkeyCoverJob].Steps[0].Env = map[string]string{"IN_IMAGE_COPY_OUT": "build/c"}
		},
		"no make target": func(_ *xkeyCoverWorkflow, mk *string) {
			*mk = "COVERAGE_THRESHOLD := 90\n"
		},
	}
	for name, mutate := range cases {
		wf, m := good(), mk
		mutate(&wf, &m)
		if p := xkeyCoverProblems(wf, m, script); len(p) == 0 {
			t.Errorf("%s: not flagged", name)
		}
	}
	noTotal := func(string) (string, error) { return xkeyThresholdCommand + "\n", nil }
	if p := xkeyCoverProblems(good(), mk, noTotal); len(p) == 0 {
		t.Error("script without go tool cover -func: not flagged")
	}
}
