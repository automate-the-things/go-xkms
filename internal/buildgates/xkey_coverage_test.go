package buildgates

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// SPEC row xkey-ci-coverage: each xkey leg of the Nested Module Tests job
// writes cover profiles and uploads them, and the xkey-coverage job merges
// them and fails when the total falls below xkey's Makefile
// COVERAGE_THRESHOLD, read from the Makefile, never copied.

const (
	xkeyLegJob           = "nested-module-test"
	xkeyGateJob          = "xkey-coverage"
	xkeyLegPrefix        = "xkey"
	xkeyThresholdCommand = "make -s -C xkey print-coverage-threshold"
)

var (
	xkeyCoverProfileFlag = regexp.MustCompile(`-coverprofile=(\S+)`)
	xkeyThresholdVar     = regexp.MustCompile(`(?m)^COVERAGE_THRESHOLD\s*:?=\s*(\d+)\s*$`)
	xkeyScriptRef        = regexp.MustCompile(`scripts/[A-Za-z0-9._-]+\.sh`)
)

type xkeyCoverWorkflow struct {
	Jobs map[string]xkeyCoverJob `yaml:"jobs"`
}

type xkeyCoverJob struct {
	Needs    xkeyNeeds `yaml:"needs"`
	Strategy struct {
		Matrix struct {
			Include []map[string]any `yaml:"include"`
		} `yaml:"matrix"`
	} `yaml:"strategy"`
	Steps []xkeyCoverStep `yaml:"steps"`
}

type xkeyCoverStep struct {
	Name string            `yaml:"name"`
	If   string            `yaml:"if"`
	Uses string            `yaml:"uses"`
	With map[string]any    `yaml:"with"`
	Env  map[string]string `yaml:"env"`
	Run  string            `yaml:"run"`
}

// xkeyNeeds reads a job's needs: as a list or as one job name.
type xkeyNeeds []string

func (n *xkeyNeeds) UnmarshalYAML(v *yaml.Node) error {
	if v.Kind == yaml.ScalarNode {
		*n = xkeyNeeds{v.Value}
		return nil
	}
	var list []string
	if err := v.Decode(&list); err != nil {
		return err
	}
	*n = list
	return nil
}

func str(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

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

func xkeyThreshold(mk string) string {
	if m := xkeyThresholdVar.FindStringSubmatch(mk); m != nil {
		return m[1]
	}
	return ""
}

// xkeyLegProfiles checks every go test line of the xkey legs writes its own
// atomic cover profile, all in one directory (relative to xkey/), and
// returns that directory.
func xkeyLegProfiles(job xkeyCoverJob) (string, []string) {
	var problems []string
	profiles := map[string]string{}
	dirs := map[string]bool{}
	legs := 0
	for _, leg := range job.Strategy.Matrix.Include {
		name := str(leg["leg"])
		if !strings.HasPrefix(name, xkeyLegPrefix) {
			continue
		}
		legs++
		lines := goTestLines(str(leg["run"]))
		if len(lines) == 0 {
			problems = append(problems, "leg "+name+": no go test line")
		}
		for _, line := range lines {
			m := xkeyCoverProfileFlag.FindStringSubmatch(line)
			if m == nil {
				problems = append(problems, "leg "+name+": go test line writes no -coverprofile: "+line)
				continue
			}
			if !strings.Contains(line, "-covermode=atomic") {
				problems = append(problems, "leg "+name+": go test line lacks -covermode=atomic: "+line)
			}
			if other, dup := profiles[m[1]]; dup {
				problems = append(problems, fmt.Sprintf("profile %s written by two go test lines (legs %q and %q)", m[1], other, name))
			}
			profiles[m[1]] = name
			dirs[path.Dir(m[1])] = true
		}
	}
	if legs == 0 {
		problems = append(problems, xkeyLegJob+": no "+xkeyLegPrefix+" leg")
	}
	if len(dirs) != 1 {
		if len(dirs) > 1 {
			problems = append(problems, xkeyLegJob+": xkey cover profiles spread over more than one directory")
		}
		return "", problems
	}
	for d := range dirs {
		return d, problems
	}
	return "", problems
}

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

	legJob, ok := wf.Jobs[xkeyLegJob]
	if !ok {
		return append(problems, "ci.yml: no "+xkeyLegJob+" job")
	}
	dir, p := xkeyLegProfiles(legJob)
	problems = append(problems, p...)
	if dir == "" {
		return problems
	}
	root := path.Join("xkey", dir)

	// scripts/in-toolchain-image.sh runs on a copy of the checkout and copies
	// back only IN_IMAGE_COPY_OUT, so the containerised leg step must name the
	// profiles' directory (relative to the root) there, or none is uploaded.
	artifact := ""
	for _, s := range legJob.Steps {
		if strings.Contains(s.Run, "scripts/in-toolchain-image.sh") && strings.Contains(s.Run, "$LEG_RUN") && s.Env["IN_IMAGE_COPY_OUT"] != root {
			problems = append(problems, s.Name+": env IN_IMAGE_COPY_OUT is '"+s.Env["IN_IMAGE_COPY_OUT"]+"', want '"+root+"' (the profiles stay in the container)")
		}
		if strings.HasPrefix(s.Uses, "actions/upload-artifact@") && strings.HasPrefix(str(s.With["path"]), root+"/") {
			artifact, _, _ = strings.Cut(str(s.With["name"]), "${{")
		}
	}
	if artifact == "" {
		return append(problems, xkeyLegJob+": no upload-artifact step uploads "+root)
	}

	gateJob, ok := wf.Jobs[xkeyGateJob]
	if !ok {
		return append(problems, "ci.yml: no "+xkeyGateJob+" job")
	}
	if !slices.Contains(gateJob.Needs, xkeyLegJob) {
		problems = append(problems, xkeyGateJob+": needs no "+xkeyLegJob)
	}
	downloads := 0
	var gate *xkeyCoverStep
	for i := range gateJob.Steps {
		s := &gateJob.Steps[i]
		if strings.HasPrefix(s.Uses, "actions/download-artifact@") {
			// One named artifact and no pattern (the toolchain image
			// handoff) is not a cover profile download.
			if str(s.With["name"]) != "" && str(s.With["pattern"]) == "" {
				continue
			}
			downloads++
			if str(s.With["pattern"]) != artifact+"*" || str(s.With["path"]) != root || str(s.With["merge-multiple"]) != "true" {
				problems = append(problems, fmt.Sprintf("%s: downloads %q to %q (merge-multiple %q), want %q merged into %q", s.Name, str(s.With["pattern"]), str(s.With["path"]), str(s.With["merge-multiple"]), artifact+"*", root))
			}
			continue
		}
		if gate == nil && xkeyScriptRef.MatchString(s.Run) && strings.Contains(s.Run, dir) {
			gate = s
		}
	}
	if downloads == 0 {
		problems = append(problems, xkeyGateJob+": no download-artifact step for "+artifact+"*")
	}
	if gate == nil {
		return append(problems, xkeyGateJob+": no step gates the profiles' directory "+dir)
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
	return problems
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

func TestXkeyCoverProblems_CanFail(t *testing.T) {
	const mk = "COVERAGE_THRESHOLD := 90\nprint-coverage-threshold:\n\t@echo $(COVERAGE_THRESHOLD)\n"
	script := func(string) (string, error) {
		return "t=$(" + xkeyThresholdCommand + ")\ngo tool cover -func=x | tail -1\n", nil
	}
	good := func() xkeyCoverWorkflow {
		var wf xkeyCoverWorkflow
		if err := yaml.Unmarshal([]byte(`jobs:
  nested-module-test:
    strategy:
      matrix:
        include:
          - leg: sdk/go
            run: |
              cd sdk/go
              go test ./...
          - leg: xkey a
            run: |
              cd xkey
              go test -covermode=atomic -coverprofile=build/c/1.out \
                ./pkg/a
          - leg: xkey b
            run: |
              cd xkey
              go test -covermode=atomic -coverprofile=build/c/2.out ./pkg/b
    steps:
      - name: tests (toolchain image)
        env:
          IN_IMAGE_COPY_OUT: xkey/build/c
        run: scripts/in-toolchain-image.sh img "$LEG_RUN"
      - name: upload
        uses: actions/upload-artifact@x
        with:
          name: cov-${{ strategy.job-index }}
          path: xkey/build/c/*.out
  xkey-coverage:
    needs: [preflight, nested-module-test]
    steps:
      - name: download
        uses: actions/download-artifact@x
        with:
          pattern: cov-*
          merge-multiple: true
          path: xkey/build/c
      - name: xkey coverage gate
        run: scripts/gate.sh build/c
`), &wf); err != nil {
			t.Fatal(err)
		}
		return wf
	}
	if p := xkeyCoverProblems(good(), mk, script); len(p) != 0 {
		t.Fatalf("good fixture flagged: %v", p)
	}
	// The gate job also takes the run's toolchain image, a download of one
	// named artifact (no pattern): it is not a cover profile download.
	withToolchain := good()
	gateJob := withToolchain.Jobs[xkeyGateJob]
	gateJob.Steps = append([]xkeyCoverStep{{
		Name: "toolchain handoff",
		Uses: "actions/download-artifact@x",
		With: map[string]any{"name": "toolchain-abc", "path": "/tmp/handoff-toolchain"},
	}}, gateJob.Steps...)
	withToolchain.Jobs[xkeyGateJob] = gateJob
	if p := xkeyCoverProblems(withToolchain, mk, script); len(p) != 0 {
		t.Fatalf("toolchain handoff download flagged: %v", p)
	}
	leg := func(wf *xkeyCoverWorkflow, i int, old, repl string) {
		l := wf.Jobs[xkeyLegJob].Strategy.Matrix.Include[i]
		l["run"] = strings.Replace(str(l["run"]), old, repl, 1)
	}
	step := func(wf *xkeyCoverWorkflow, job string, i int) *xkeyCoverStep {
		return &wf.Jobs[job].Steps[i]
	}
	cases := map[string]func(*xkeyCoverWorkflow, *string){
		"no profile": func(wf *xkeyCoverWorkflow, _ *string) {
			leg(wf, 2, "-coverprofile=build/c/2.out", "")
		},
		"no atomic": func(wf *xkeyCoverWorkflow, _ *string) {
			leg(wf, 1, "-covermode=atomic ", "")
		},
		"profile shared by two legs": func(wf *xkeyCoverWorkflow, _ *string) {
			leg(wf, 2, "2.out", "1.out")
		},
		"profiles in two directories": func(wf *xkeyCoverWorkflow, _ *string) {
			leg(wf, 2, "build/c/2.out", "build/d/2.out")
		},
		"profiles not copied out": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyLegJob, 0).Env = nil
		},
		"copied out from elsewhere": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyLegJob, 0).Env = map[string]string{"IN_IMAGE_COPY_OUT": "build/c"}
		},
		"no upload": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyLegJob, 1).Uses = ""
		},
		"no gate job": func(wf *xkeyCoverWorkflow, _ *string) {
			delete(wf.Jobs, xkeyGateJob)
		},
		"gate job runs before the legs": func(wf *xkeyCoverWorkflow, _ *string) {
			j := wf.Jobs[xkeyGateJob]
			j.Needs = xkeyNeeds{"preflight"}
			wf.Jobs[xkeyGateJob] = j
		},
		"download into another directory": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyGateJob, 0).With["path"] = "build/c"
		},
		"download of another artifact": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyGateJob, 0).With["pattern"] = "coverage-*"
		},
		"no download": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyGateJob, 0).Uses = ""
		},
		"no gate step": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyGateJob, 1).Run = "true"
		},
		"copied threshold": func(wf *xkeyCoverWorkflow, _ *string) {
			step(wf, xkeyGateJob, 1).Run = "scripts/gate.sh build/c 90"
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
