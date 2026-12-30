package buildgates

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	tpm2FIPSTarget = "test-tpm2-simulator-fips"
	// tpm2SimulatorTag builds the simulator tests in; without it go test
	// leaves them out and still passes.
	tpm2SimulatorTag = "tpm_simulator"
	// tpm2FIPSHandlers cannot run whole: its tests that reach the pre-signing
	// lint panic in FIPS-only mode (docs/fips/engineering.md).
	tpm2FIPSHandlers = "./pkg/acme/server/handlers"
)

// tpm2FIPSPackages are the packages the FIPS-only suite runs whole, that is
// without a -run or -skip filter. Each has tests that need tpm2SimulatorTag.
var tpm2FIPSPackages = []string{"./pkg/tpm2/...", "./pkg/backend/tpm2/...", "./pkg/ca", "./pkg/xkms"}

// tpm2FIPSHandlerTests are tests of tpm2FIPSHandlers the FIPS-only suite has
// to run, at least one for each TPM topic its -run selector names.
var tpm2FIPSHandlerTests = []string{
	"TestAlgorithmStringToID",
	"TestAttestationError_Error",
	"TestChallengeHandler_Endorse01_CompleteRecordsTheActivationToken",
	"TestChallengeHandler_Enroll01_DialsRaftAddressHost",
	"TestCompareKeyMaps_RSAKeys",
	"TestComplianceHooks_Registry_Integration",
	"TestEventTypeToString",
	"TestExtendPCR",
	"TestExtendPCR_SHA1Coverage",
	"TestFinalizeEKCertificateIsNotCTLogged",
	"TestNewDeviceAttestVerifier_ReturnsAttestedIdentityAndEvidence",
	"TestNewDeviceProfileHook",
	"TestNewEventLogValidationHook",
	"TestNewPCRValidationHook",
	"TestNewQuoteValidationHook",
	"TestOrderDeviceConfiguration_AmbiguousEvidenceIsRefused",
	"TestOrderFinalize_TCGCSR_NoActivationRecordIsRefused",
	"TestParseCryptoAgileEvent_Handlers90",
	"TestParseLegacyEvent",
	"TestParseSpecIDEvent",
	"TestParseTPMSignature",
	"TestValidateDeviceAgainstProfile",
	"TestValidateEventLogAgainstPCRs",
}

// TestTPM2FIPSSuiteIsWired fails when test-tpm2-simulator-fips runs a go test
// outside FIPS-only mode, no longer covers one of tpm2FIPSPackages with the
// simulator tests built in, or no longer selects one of tpm2FIPSHandlerTests,
// or when coverage-lanes, through which CI runs it, does not depend on it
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
	// Most mutations leave the tags alone, so the sources are read once per tag list.
	byTags := map[string][]string{}
	declared := func(tags []string) []string {
		key := strings.Join(tags, " ")
		if _, ok := byTags[key]; !ok {
			byTags[key] = testNamesBuiltWith(t, filepath.Join(repoRoot, tpm2FIPSHandlers), tags)
		}
		return slices.Clone(byTags[key])
	}
	problems := tpm2FIPSSuiteProblems(out, prereqs, declared)
	for _, problem := range problems {
		t.Error(problem)
	}
	if len(problems) > 0 {
		return
	}

	// The gate has to notice each part being taken out of the real expansion.
	type mutation struct {
		name     string
		out      string
		prereqs  []string
		declared func(tags []string) []string
	}
	mutations := []mutation{
		{"coverage-lanes without the target", out, slices.DeleteFunc(slices.Clone(prereqs), func(p string) bool { return p == tpm2FIPSTarget }), declared},
		{"no go test", "", prereqs, declared},
	}
	for _, pkg := range tpm2FIPSPackages {
		mutations = append(mutations,
			mutation{"without " + pkg, strings.ReplaceAll(out, " "+pkg, ""), prereqs, declared},
			mutation{"filtered " + pkg, strings.ReplaceAll(out, " "+pkg, " -run TCG "+pkg), prereqs, declared})
	}
	lines := strings.Split(out, "\n")
	// mutateLine adds the expansion with line i replaced, or removed when
	// line is empty.
	mutateLine := func(name string, i int, line string) {
		if line == lines[i] {
			t.Errorf("the mutation %q changes nothing", name)
			return
		}
		mutated := slices.Clone(lines)
		mutated[i] = line
		mutations = append(mutations, mutation{name, strings.Join(mutated, "\n"), prereqs, declared})
	}
	runFlag := regexp.MustCompile(` -run "[^"]*"`)
	for i, line := range lines {
		if !strings.Contains(line, "go test ") {
			continue
		}
		mutateLine("without GODEBUG: "+line, i, strings.Replace(line, "GODEBUG=fips140=only ", "", 1))
		mutateLine("without the command: "+line, i, "")
		if !strings.Contains(line, " "+tpm2FIPSHandlers) {
			mutateLine("without "+tpm2SimulatorTag+": "+line, i, strings.Replace(line, " "+tpm2SimulatorTag, "", 1))
			continue
		}
		mutateLine("whose handler selector matches no test", i, runFlag.ReplaceAllString(line, ` -run "NoSuchTest"`))
		mutateLine("whose handler selector leaves the PCR tests out", i, runFlag.ReplaceAllString(line, ` -run "TCG|E[Kk]|AK|IDevID|Endorse|Enroll"`))
		mutateLine("whose handler selector names subtests", i, runFlag.ReplaceAllString(line, ` -run "Test/NoSuchSubtest"`))
		mutateLine("that skips handler tests", i, runFlag.ReplaceAllString(line, `$0 -skip PCR`))
		mutateLine("that builds no handler test", i, strings.Replace(line, " codec_json", "", 1))
	}
	for _, name := range tpm2FIPSHandlerTests {
		mutations = append(mutations, mutation{"after " + name + " is renamed", out, prereqs, func(tags []string) []string {
			return slices.DeleteFunc(declared(tags), func(n string) bool { return n == name })
		}})
	}
	for _, m := range mutations {
		if len(tpm2FIPSSuiteProblems(m.out, m.prereqs, m.declared)) == 0 {
			t.Errorf("the gate accepts a suite %s", m.name)
		}
	}
}

// tpm2FIPSSuiteProblems judges the commands test-tpm2-simulator-fips expands
// to and the prerequisites of coverage-lanes. declared lists the tests of
// tpm2FIPSHandlers that a build with the given tags holds.
func tpm2FIPSSuiteProblems(out string, prereqs []string, declared func(tags []string) []string) []string {
	const prefix = "GODEBUG=fips140=only go test "
	var problems, whole, selected []string
	for line := range strings.SplitSeq(out, "\n") {
		if !strings.Contains(line, "go test ") {
			continue
		}
		args, ok := strings.CutPrefix(line, prefix)
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: %q does not run under GODEBUG=fips140=only", tpm2FIPSTarget, line))
			continue
		}
		cmd, err := parseTPM2FIPSCommand(args)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %q: %v", tpm2FIPSTarget, line, err))
			continue
		}
		if cmd.run == nil && slices.Contains(cmd.tags, tpm2SimulatorTag) {
			whole = append(whole, cmd.packages...)
		}
		if slices.Contains(cmd.packages, tpm2FIPSHandlers) {
			for _, name := range declared(cmd.tags) {
				if cmd.run == nil || cmd.run.MatchString(name) {
					selected = append(selected, name)
				}
			}
		}
	}
	for _, pkg := range tpm2FIPSPackages {
		if !slices.Contains(whole, pkg) {
			problems = append(problems, fmt.Sprintf("%s: no go test runs all of %s with the %s tag", tpm2FIPSTarget, pkg, tpm2SimulatorTag))
		}
	}
	for _, name := range tpm2FIPSHandlerTests {
		if !slices.Contains(selected, name) {
			problems = append(problems, fmt.Sprintf("%s: no go test of %s runs %s: its -run selector does not match it, or the package has no such test", tpm2FIPSTarget, tpm2FIPSHandlers, name))
		}
	}
	if !slices.Contains(prereqs, tpm2FIPSTarget) {
		problems = append(problems, fmt.Sprintf("coverage-lanes does not depend on %s, so CI does not run it", tpm2FIPSTarget))
	}
	return problems
}

// tpm2FIPSCommand is one go test command of test-tpm2-simulator-fips.
type tpm2FIPSCommand struct {
	tags     []string
	run      *regexp.Regexp // nil without a -run flag
	packages []string
}

// parseTPM2FIPSCommand reads the arguments of a go test command. It refuses
// every flag it does not know, since one such as -skip, -list or -count=0
// leaves tests out, and every argument that is no package path.
func parseTPM2FIPSCommand(args string) (tpm2FIPSCommand, error) {
	var cmd tpm2FIPSCommand
	fields, err := shellFields(args)
	if err != nil {
		return cmd, err
	}
	for i := 0; i < len(fields); i++ {
		if strings.HasPrefix(fields[i], "./") {
			cmd.packages = append(cmd.packages, fields[i])
			continue
		}
		name, value, joined := strings.Cut(fields[i], "=")
		if !slices.Contains([]string{"-tags", "-run", "-timeout"}, name) {
			return cmd, fmt.Errorf("the gate does not know the argument %q", fields[i])
		}
		if !joined {
			if i++; i == len(fields) {
				return cmd, fmt.Errorf("%s has no value", name)
			}
			value = fields[i]
		}
		switch name {
		case "-tags":
			cmd.tags = strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == ',' })
		case "-run":
			if strings.Contains(value, "/") {
				return cmd, fmt.Errorf("the -run selector %q filters subtests", value)
			}
			if cmd.run, err = regexp.Compile(value); err != nil {
				return cmd, fmt.Errorf("-run selector: %w", err)
			}
		}
	}
	return cmd, nil
}

// testNamesBuiltWith lists the tests the source files of dir declare, of the
// files a build with tags includes.
func testNamesBuiltWith(t *testing.T, dir string, tags []string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := build.Default
	ctx.BuildTags = tags
	var names []string
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		built, err := ctx.MatchFile(dir, entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		if !built {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entry.Name()), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && isTestName(fn.Name.Name) && hasTestSignature(fn, "T") {
				names = append(names, fn.Name.Name)
			}
		}
	}
	return names
}
