package buildgates

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const tpm2FIPSTarget = "test-tpm2-simulator-fips"

// tpm2FIPSPackages are the packages the FIPS-only suite runs whole, that is
// without a -run or -skip filter.
var tpm2FIPSPackages = []string{"./pkg/tpm2/...", "./pkg/backend/tpm2/...", "./pkg/ca"}

// TestTPM2FIPSSuiteIsWired fails when test-tpm2-simulator-fips runs a go test
// outside FIPS-only mode or no longer covers one of tpm2FIPSPackages, or when
// coverage-lanes, through which CI runs it, does not depend on it
// (docs/SPEC.md, row tpm2; #2875).
func TestTPM2FIPSSuiteIsWired(t *testing.T) {
	out, err := makeN("GO=go", tpm2FIPSTarget)
	if err != nil {
		t.Fatalf("make -n %s: %v\n%s", tpm2FIPSTarget, err, out)
	}
	prereqs, ok := makePrerequisites(readMakefile(t), "coverage-lanes")
	if !ok {
		t.Fatal("the Makefile has no coverage-lanes rule")
	}
	problems := tpm2FIPSSuiteProblems(out, prereqs)
	for _, problem := range problems {
		t.Error(problem)
	}
	if len(problems) > 0 {
		return
	}

	// The gate has to notice each part being taken out of the real expansion.
	type mutation struct {
		name    string
		out     string
		prereqs []string
	}
	mutations := []mutation{
		{"coverage-lanes without the target", out, slices.DeleteFunc(slices.Clone(prereqs), func(p string) bool { return p == tpm2FIPSTarget })},
		{"no go test", "", prereqs},
	}
	for _, pkg := range tpm2FIPSPackages {
		mutations = append(mutations,
			mutation{"without " + pkg, strings.ReplaceAll(out, " "+pkg, ""), prereqs},
			mutation{"filtered " + pkg, strings.ReplaceAll(out, " "+pkg, " -run TCG "+pkg), prereqs})
	}
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if strings.Contains(line, "go test ") {
			mutated := slices.Clone(lines)
			mutated[i] = strings.Replace(line, "GODEBUG=fips140=only ", "", 1)
			mutations = append(mutations, mutation{"without GODEBUG: " + line, strings.Join(mutated, "\n"), prereqs})
		}
	}
	for _, m := range mutations {
		if len(tpm2FIPSSuiteProblems(m.out, m.prereqs)) == 0 {
			t.Errorf("the gate accepts a suite %s", m.name)
		}
	}
}

// tpm2FIPSSuiteProblems judges the commands test-tpm2-simulator-fips expands
// to and the prerequisites of coverage-lanes.
func tpm2FIPSSuiteProblems(out string, prereqs []string) []string {
	var problems, whole []string
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, "go test ") {
			continue
		}
		if !strings.HasPrefix(line, "GODEBUG=fips140=only go test ") {
			problems = append(problems, fmt.Sprintf("%s: %q does not run under GODEBUG=fips140=only", tpm2FIPSTarget, line))
		}
		if !strings.Contains(line, " -run") && !strings.Contains(line, " -skip") {
			whole = append(whole, strings.Fields(line)...)
		}
	}
	for _, pkg := range tpm2FIPSPackages {
		if !slices.Contains(whole, pkg) {
			problems = append(problems, fmt.Sprintf("%s: no go test runs all of %s", tpm2FIPSTarget, pkg))
		}
	}
	if !slices.Contains(prereqs, tpm2FIPSTarget) {
		problems = append(problems, fmt.Sprintf("coverage-lanes does not depend on %s, so CI does not run it", tpm2FIPSTarget))
	}
	return problems
}
