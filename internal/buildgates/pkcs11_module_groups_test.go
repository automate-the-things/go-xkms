package buildgates

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// pkcs11ModuleSuiteDir is the package integration-test-pkcs11-module runs, one
// go test invocation per PKCS11_MODULE_TEST_GROUPS -run pattern (#2991).
const pkcs11ModuleSuiteDir = "test/integration/pkcs11/module"

// pkcs11ModuleGateTimeout is the PKCS11_TEST_TIMEOUT the gate expands the
// target's command list with, so it can tell each group's budget is that one.
const pkcs11ModuleGateTimeout = "17m"

// pkcs11ModuleGateExtraTags is the GO_BUILD_TAGS the gate expands the target's
// command list with, so it can tell each group's -tags carries the tags a
// caller adds on top of integration.
const pkcs11ModuleGateExtraTags = "pkcs11gate_extra_a pkcs11gate_extra_b"

// pkcs11ModuleGatePIN is the PKCS11_PIN and PKCS11_SO_PIN the gate expands the
// target's command list with. The gate quotes the expanded commands in its
// failures, so it never expands them with the PINs a caller configures.
const pkcs11ModuleGatePIN = "pkcs11-gate-dummy-pin"

// pkcs11ModuleGroupsAssign finds the PKCS11_MODULE_TEST_GROUPS assignment.
var pkcs11ModuleGroupsAssign = regexp.MustCompile(`(?m)^PKCS11_MODULE_TEST_GROUPS\s*:?=\s*(.*)$`)

// TestPKCS11ModuleGroupsRunEveryTestOnce holds the split of the PKCS#11 module
// suite to its promise: the target runs one go test per pattern, and every
// top-level test the integration tag builds is selected by exactly one
// pattern. A test no pattern selects would silently stop running in CI; one two
// patterns select would run twice. The recipe is held to running the expanded
// PKCS11_MODULE_TEST_CMDS, which is held to one go test per pattern.
func TestPKCS11ModuleGroupsRunEveryTestOnce(t *testing.T) {
	mk := readMakefile(t)

	m := pkcs11ModuleGroupsAssign.FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("the Makefile has no PKCS11_MODULE_TEST_GROUPS assignment")
	}
	var groups []*regexp.Regexp
	for _, p := range strings.Fields(m[1]) {
		re, err := regexp.Compile(p)
		if err != nil {
			t.Fatalf("PKCS11_MODULE_TEST_GROUPS pattern %q does not compile as go test -run would: %v", p, err)
		}
		if strings.Contains(p, "/") {
			t.Errorf("PKCS11_MODULE_TEST_GROUPS pattern %q holds a '/': go test -run would read it as a subtest filter", p)
		}
		groups = append(groups, re)
	}
	if len(groups) < 2 {
		t.Fatalf("PKCS11_MODULE_TEST_GROUPS = %q: want at least two groups", m[1])
	}

	recipe, ok := makeRecipe(mk, "integration-test-pkcs11-module")
	if !ok {
		t.Fatal("the Makefile has no integration-test-pkcs11-module rule")
	}
	for _, problem := range pkcs11ModuleRecipeProblems(recipe, pkcs11ModuleTestCmds(t), strings.Fields(m[1])) {
		t.Error(problem)
	}

	names, unplaced := integrationTestNames(t, filepath.Join(repoRoot, pkcs11ModuleSuiteDir))
	for _, name := range unplaced {
		t.Errorf("%s in %s is named as a test but its signature is not func(*testing.T): the gate cannot place it in a PKCS11_MODULE_TEST_GROUPS group", name, pkcs11ModuleSuiteDir)
	}
	if len(names) == 0 {
		t.Fatalf("found no integration-tagged top-level tests in %s", pkcs11ModuleSuiteDir)
	}
	selected := make([]int, len(groups))
	for _, name := range names {
		var hits []string
		for i, re := range groups {
			if re.MatchString(name) {
				hits = append(hits, re.String())
				selected[i]++
			}
		}
		if len(hits) != 1 {
			t.Errorf("%s is selected by %d PKCS11_MODULE_TEST_GROUPS patterns %q, want exactly 1", name, len(hits), hits)
		}
	}
	for i, n := range selected {
		if n == 0 {
			t.Errorf("PKCS11_MODULE_TEST_GROUPS pattern %q selects no test", groups[i])
		}
	}
}

// pkcs11ModuleRecipeProblems lists the ways the integration-test-pkcs11-module
// recipe, and expanded, the go test command list it runs, fail to run one go
// test per group under its own budget.
func pkcs11ModuleRecipeProblems(recipe, expanded string, groups []string) []string {
	var problems []string
	const wantRecipe = "$(call run_with_server,$(PKCS11_MODULE_TEST_CMDS),integration-test-pkcs11-module)"
	if got := strings.TrimSpace(recipe); got != wantRecipe {
		problems = append(problems, fmt.Sprintf("integration-test-pkcs11-module recipe is %q, want exactly %q: the gate checks the command list PKCS11_MODULE_TEST_CMDS, so the recipe runs that and nothing else", got, wantRecipe))
	}
	cmds := strings.Split(expanded, "&&")
	for i := range cmds {
		cmds[i] = strings.TrimSpace(cmds[i])
	}
	if cmds[len(cmds)-1] != "true" {
		return append(problems, fmt.Sprintf("PKCS11_MODULE_TEST_CMDS expands to %q: want one go test per group joined by && and ending in true", expanded))
	}
	cmds = cmds[:len(cmds)-1]
	if len(cmds) != len(groups) {
		return append(problems, fmt.Sprintf("PKCS11_MODULE_TEST_CMDS runs %d commands for %d PKCS11_MODULE_TEST_GROUPS patterns, want one go test per group: %q", len(cmds), len(groups), expanded))
	}
	for i, cmd := range cmds {
		for _, p := range pkcs11ModuleInvocationProblems(cmd, groups[i]) {
			problems = append(problems, fmt.Sprintf("PKCS11_MODULE_TEST_CMDS command %d (group %q): %s; command: %q", i+1, groups[i], p, cmd))
		}
	}
	return problems
}

// pkcs11ModuleInvocationProblems lists the ways cmd is not one go test of the
// module suite, built with the integration tag, under the gate's
// PKCS11_TEST_TIMEOUT, with every tag of pkcs11ModuleGateExtraTags, running
// each test once (-count=1, no GOFLAGS or GOENV assignment), selecting
// exactly group.
func pkcs11ModuleInvocationProblems(cmd, group string) []string {
	if strings.ContainsAny(unquoted(cmd), ";|&`<>") {
		return []string{"holds a shell operator: want a single go test"}
	}
	fields := strings.Fields(cmd)
	at := slices.Index(fields, "test")
	if at < 1 || (fields[at-1] != "go" && !strings.HasSuffix(fields[at-1], "/go")) {
		return []string{"is not a go test command"}
	}
	var problems []string
	for _, env := range fields[:at-1] {
		name, _, ok := strings.Cut(env, "=")
		if strings.HasPrefix(env, "-") || !ok {
			problems = append(problems, fmt.Sprintf("%q before go test is not an environment assignment", env))
			continue
		}
		// go test reads test flags such as -count, -skip and -run from
		// GOFLAGS, and from the go env file GOENV names: a flag set there runs
		// out of the gate's sight, so the command sets neither.
		if name == "GOFLAGS" || name == "GOENV" {
			problems = append(problems, fmt.Sprintf("%q before go test: go test reads test flags from %s, which the gate cannot check; put the flag on the go test command line", env, name))
		}
	}
	var tags, timeouts, runs, pkgs, counts []string
	args := fields[at+1:]
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-v":
		case strings.HasPrefix(a, "-count="):
			counts = append(counts, strings.TrimPrefix(a, "-count="))
		case strings.HasPrefix(a, "-tags="):
			tags = append(tags, strings.Trim(strings.TrimPrefix(a, "-tags="), "'\""))
		case a == "-timeout" || a == "-run":
			if i+1 == len(args) {
				problems = append(problems, a+" has no value")
				break
			}
			i++
			if a == "-timeout" {
				timeouts = append(timeouts, args[i])
			} else {
				runs = append(runs, args[i])
			}
		case strings.HasPrefix(a, "-"):
			problems = append(problems, fmt.Sprintf("flag %q: want only -v, -count, -tags, -timeout and -run", a))
		default:
			pkgs = append(pkgs, a)
		}
	}
	// -count=0 runs no test and -count=2 runs each twice: the gate counts
	// every test as run once, so the command holds exactly one -count=1. It
	// must hold one: a -count in the GOFLAGS of the caller's environment
	// applies when the command line sets none, and the command line wins.
	if len(counts) != 1 || counts[0] != "1" {
		problems = append(problems, fmt.Sprintf("-count %q: want exactly one -count=1, so each test runs exactly once whatever GOFLAGS holds", counts))
	}
	wantTags := append([]string{"integration"}, strings.Fields(pkcs11ModuleGateExtraTags)...)
	if len(tags) != 1 {
		problems = append(problems, fmt.Sprintf("-tags %q: want one -tags holding %s", tags, strings.Join(wantTags, ",")))
	} else {
		got := strings.Split(tags[0], ",")
		for _, w := range wantTags {
			if !slices.Contains(got, w) {
				problems = append(problems, fmt.Sprintf("-tags %q: lacks %s, want every tag of integration and GO_BUILD_TAGS %q", tags[0], w, pkcs11ModuleGateExtraTags))
			}
		}
	}
	if len(timeouts) != 1 || timeouts[0] != pkcs11ModuleGateTimeout {
		problems = append(problems, fmt.Sprintf("-timeout %q: want one -timeout $(PKCS11_TEST_TIMEOUT)", timeouts))
	}
	if want := "'" + group + "'"; len(runs) != 1 || runs[0] != want {
		problems = append(problems, fmt.Sprintf("-run %q: want one -run %s", runs, want))
	}
	if want := "./" + pkcs11ModuleSuiteDir + "/..."; len(pkgs) != 1 || pkgs[0] != want {
		problems = append(problems, fmt.Sprintf("packages %q: want %s", pkgs, want))
	}
	return problems
}

// unquoted is cmd without its single-quoted words, which the shell passes on
// as they are, so a | in a -run pattern is no pipe.
func unquoted(cmd string) string {
	var b strings.Builder
	quoted := false
	for _, r := range cmd {
		if r == '\'' {
			quoted = !quoted
			continue
		}
		if !quoted {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// pkcs11ModuleTestCmds expands PKCS11_MODULE_TEST_CMDS through make, with the
// gate's GO_BUILD_TAGS and PKCS11_TEST_TIMEOUT, and with pkcs11ModuleGatePIN
// for both PINs: a make command-line variable overrides the caller's
// environment, so no configured PIN reaches the gate's failure messages.
func pkcs11ModuleTestCmds(t *testing.T) string {
	t.Helper()
	const marker = "PKCS11_MODULE_TEST_CMDS="
	cmd := exec.Command("make", "-s", "--no-print-directory", "-C", repoRoot,
		"GO_BUILD_TAGS="+pkcs11ModuleGateExtraTags, "PKCS11_TEST_TIMEOUT="+pkcs11ModuleGateTimeout,
		"PKCS11_PIN="+pkcs11ModuleGatePIN, "PKCS11_SO_PIN="+pkcs11ModuleGatePIN,
		"--eval", "pkcs11-module-gate-print: ; $(info "+marker+"$(PKCS11_MODULE_TEST_CMDS))@:",
		"pkcs11-module-gate-print")
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("make could not expand PKCS11_MODULE_TEST_CMDS: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, marker); ok {
			return v
		}
	}
	t.Fatalf("make printed no %s line:\n%s", marker, out)
	return ""
}

// integrationTestNames lists the top-level tests go test ./... could run in dir
// and its subpackages with the integration tag and any other tags: the target
// builds with go_tags, to which GO_BUILD_TAGS adds tags, so a test in a file
// that needs more than integration still runs in some build of it. unplaced
// names each top-level TestXxx function whose signature the gate cannot read
// as a test, so the gate fails on it by name instead of leaving it out.
func integrationTestNames(t *testing.T, dir string) (names, unplaced []string) {
	t.Helper()
	fset := token.NewFileSet()
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			// go test's ./... skips testdata and _ or . prefixed directories.
			if n := d.Name(); p != dir && (n == "testdata" || strings.HasPrefix(n, "_") || strings.HasPrefix(n, ".")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, "_test.go") {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, p, src, parser.ParseComments)
		if err != nil {
			return err
		}
		if !buildableWithIntegrationTag(t, p, f) {
			return nil
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !isTestName(fn.Name.Name) {
				continue
			}
			if fn.Name.Name == "TestMain" && hasTestSignature(fn, "M") {
				// go test runs TestMain(m *testing.M) as the package's main, not as a test.
				continue
			}
			if hasTestSignature(fn, "T") {
				names = append(names, fn.Name.Name)
			} else {
				unplaced = append(unplaced, fn.Name.Name)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return names, unplaced
}

// buildableWithIntegrationTag reports whether the file's //go:build line, if
// any, holds for some set of tags that includes integration.
func buildableWithIntegrationTag(t *testing.T, path string, f *ast.File) bool {
	t.Helper()
	for _, group := range f.Comments {
		if group.Pos() >= f.Package {
			break
		}
		for _, c := range group.List {
			if !constraint.IsGoBuild(c.Text) {
				continue
			}
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				t.Fatalf("%s: build constraint %q: %v", path, c.Text, err)
			}
			var tags []string
			expr.Eval(func(tag string) bool {
				if tag != "integration" && !slices.Contains(tags, tag) {
					tags = append(tags, tag)
				}
				return false
			})
			if len(tags) > 16 {
				t.Fatalf("%s: build constraint %q names %d tags, too many to try every set", path, c.Text, len(tags))
			}
			for set := 0; set < 1<<len(tags); set++ {
				if expr.Eval(func(tag string) bool {
					i := slices.Index(tags, tag)
					return i < 0 || set&(1<<i) != 0
				}) {
					return true
				}
			}
			return false
		}
	}
	return true
}

// isTestName reports whether name is one go test reads as a test: TestXxx
// where Xxx does not start with a lower-case letter.
func isTestName(name string) bool {
	if !strings.HasPrefix(name, "Test") {
		return false
	}
	if rest := name[len("Test"):]; rest != "" {
		r, _ := utf8.DecodeRuneInString(rest)
		if unicode.IsLower(r) {
			return false
		}
	}
	return true
}

// hasTestSignature reports whether fn has the signature go test accepts for a
// test (arg T) or a TestMain (arg M): one *arg or *pkg.arg parameter, no result
// and no type parameters. go test reads the type by name only, as the testing package may be imported under any
// name or with a dot.
func hasTestSignature(fn *ast.FuncDecl, arg string) bool {
	if fn.Type.TypeParams != nil && len(fn.Type.TypeParams.List) > 0 {
		return false
	}
	if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
		return false
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch x := star.X.(type) {
	case *ast.Ident:
		return x.Name == arg
	case *ast.SelectorExpr:
		return x.Sel.Name == arg
	}
	return false
}
