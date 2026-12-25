package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// makeRuleLine matches a Makefile rule line: one or more target names, then
// `:` or `::`, and not a variable assignment (`:=`, `::=`).
var makeRuleLine = regexp.MustCompile(`(?m)^([A-Za-z0-9_.%/-][A-Za-z0-9_.%/ \t-]*?)[ \t]*::?([^=\n][^\n]*)?$`)

// makefileTargets returns every target a rule line of makefile names.
func makefileTargets(makefile string) map[string]bool {
	targets := map[string]bool{}
	for _, m := range makeRuleLine.FindAllStringSubmatch(makefile, -1) {
		for _, name := range strings.Fields(m[1]) {
			targets[name] = true
		}
	}
	return targets
}

// workflowMakeTargets returns the make targets the step commands of a
// workflow name, one entry per call: a line (after an optional `run:` and
// leading blanks) that starts with `make `. A call that names another
// Makefile (-C, -f) or a target held in a variable or quotes is skipped: no
// Makefile of this repository can be checked for it.
func workflowMakeTargets(workflow string) []string {
	var targets []string
	for _, line := range strings.Split(workflow, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimSpace(strings.TrimPrefix(line, "run:"))
		rest, ok := strings.CutPrefix(line, "make ")
		if !ok {
			continue
		}
		fields := strings.Fields(rest)
		if slices.ContainsFunc(fields, func(f string) bool {
			return f == "-C" || f == "-f" || strings.HasPrefix(f, "--directory") || strings.HasPrefix(f, "--file") || strings.HasPrefix(f, "--makefile")
		}) {
			continue
		}
		for _, f := range fields {
			if f == "||" || f == "&&" || f == ";" || f == "|" || strings.HasPrefix(f, "#") {
				break
			}
			if strings.HasPrefix(f, "-") || strings.Contains(f, "=") || strings.ContainsAny(f[:1], `$"'{`) {
				continue
			}
			targets = append(targets, strings.TrimRight(f, ";"))
		}
	}
	return targets
}

// missingWorkflowTargets returns the targets workflow calls that the
// Makefile does not define.
func missingWorkflowTargets(workflow string, defined map[string]bool) []string {
	var missing []string
	for _, target := range workflowMakeTargets(workflow) {
		if !defined[target] && !slices.Contains(missing, target) {
			missing = append(missing, target)
		}
	}
	return missing
}

// TestWorkflowMakeTargetsExist pins go-xkms#2962: docker-tests.yml called
// `make docker-integration-test`, which no Makefile rule defines, so its
// integration job could only fail. Every make target a workflow step calls is
// a target of the Makefile.
func TestWorkflowMakeTargetsExist(t *testing.T) {
	defined := makefileTargets(readMakefile(t))
	files, err := filepath.Glob(filepath.Join(repoRoot, ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("list workflows: %v (%d files)", err, len(files))
	}
	calls := 0
	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("read %s: %v", file, err)
		}
		calls += len(workflowMakeTargets(string(data)))
		for _, target := range missingWorkflowTargets(string(data), defined) {
			t.Errorf("%s calls `make %s`, which the Makefile does not define", filepath.Base(file), target)
		}
	}
	if calls == 0 {
		t.Fatal("no workflow calls make: the check checks nothing")
	}
}

func TestMissingWorkflowTargets(t *testing.T) {
	makefile := ".PHONY: a\na: b\nb c:\n\t@true\nd::\nVAR := x\ne ?= y\n"
	defined := makefileTargets(makefile)
	for _, want := range []string{"a", "b", "c", "d"} {
		if !defined[want] {
			t.Errorf("makefileTargets misses %s", want)
		}
	}
	for _, not := range []string{"VAR", "e", ".PHONY a"} {
		if defined[not] {
			t.Errorf("makefileTargets counts %q as a target", not)
		}
	}
	cases := []struct {
		name, workflow string
		want           []string
	}{
		{"defined targets", "        run: make a\n      - run: |\n          make b c X=1 || true\n", nil},
		{"undefined target", "        run: make docker-integration-test\n", []string{"docker-integration-test"}},
		{"undefined after a flag", "          make --no-print-directory a nope GO_BUILD_TAGS=\"$T\"\n", []string{"nope"}},
		{"step name is not a call", "      - name: make nope\n", nil},
		{"another Makefile", "          make -C xkey nope\n", nil},
		{"target in a variable", "          make \"$SOAK_TARGET\" X=1\n", nil},
		{"command substitution", "          echo \"$(make -s nope)\"\n", nil},
	}
	for _, tc := range cases {
		if got := missingWorkflowTargets(tc.workflow, defined); !slices.Equal(got, tc.want) {
			t.Errorf("%s: missing = %q, want %q", tc.name, got, tc.want)
		}
	}
}

// TestCoverageRaceJobRunsTheRaceDetector pins go-xkms#2962: the Race
// Detector job of coverage.yml ran `make test`, which runs no test under
// -race, so the job could pass with a data race on main.
func TestCoverageRaceJobRunsTheRaceDetector(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "coverage.yml"))
	if err != nil {
		t.Fatalf("read coverage.yml: %v", err)
	}
	_, job, ok := strings.Cut(string(data), "\n  race:\n")
	if !ok {
		t.Fatal("coverage.yml has no race job")
	}
	if next := regexp.MustCompile(`\n  [a-z][a-z0-9_-]*:\n`).FindStringIndex(job); next != nil {
		job = job[:next[0]]
	}
	if got := workflowMakeTargets(job); !slices.Equal(got, []string{"race"}) {
		t.Errorf("the coverage.yml race job calls make %q, want [race]", got)
	}
}
