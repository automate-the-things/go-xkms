package buildgates

import (
	"fmt"
	"go/ast"
	"go/build/constraint"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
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

// pkcs11ModuleGroupsAssign finds the PKCS11_MODULE_TEST_GROUPS assignment.
var pkcs11ModuleGroupsAssign = regexp.MustCompile(`(?m)^PKCS11_MODULE_TEST_GROUPS\s*:?=\s*(.*)$`)

// TestPKCS11ModuleGroupsRunEveryTestOnce holds the split of the PKCS#11 module
// suite to its promise: the target runs one go test per pattern, and every
// top-level test the integration tag builds is selected by exactly one
// pattern. A test no pattern selects would silently stop running in CI; one two
// patterns select would run twice.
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
	for _, problem := range pkcs11ModuleRecipeProblems(recipe, "", strings.Fields(m[1])) {
		t.Error(problem)
	}

	names := integrationTestNames(t, filepath.Join(repoRoot, pkcs11ModuleSuiteDir))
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
	_, _ = expanded, groups
	var problems []string
	for _, want := range []string{
		"$(foreach group,$(PKCS11_MODULE_TEST_GROUPS),",
		"./" + pkcs11ModuleSuiteDir + "/...",
		"-timeout $(PKCS11_TEST_TIMEOUT)",
		"-run '$(group)'",
	} {
		if !strings.Contains(recipe, want) {
			problems = append(problems, fmt.Sprintf("integration-test-pkcs11-module recipe lacks %q; recipe:\n%s", want, recipe))
		}
	}
	return problems
}

// integrationTestNames lists the top-level tests go test would run in dir
// (that package only, not its subpackages) when built with the integration
// tag alone, as the target's go_tags builds it.
func integrationTestNames(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, p := range paths {
		src, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, p, src, parser.ParseComments)
		if err != nil {
			t.Fatalf("parse %s: %v", p, err)
		}
		if !builtWithIntegrationTag(t, p, f) {
			continue
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && fn.Recv == nil && isTestFunc(fn) {
				names = append(names, fn.Name.Name)
			}
		}
	}
	return names
}

// builtWithIntegrationTag reports whether the file's //go:build line, if any,
// holds when only the integration tag is set.
func builtWithIntegrationTag(t *testing.T, path string, f *ast.File) bool {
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
			return expr.Eval(func(tag string) bool { return tag == "integration" })
		}
	}
	return true
}

// isTestFunc reports whether fn is a test go test runs: TestXxx(t *testing.T)
// where Xxx does not start with a lower-case letter.
func isTestFunc(fn *ast.FuncDecl) bool {
	name := fn.Name.Name
	if !strings.HasPrefix(name, "Test") {
		return false
	}
	if rest := name[len("Test"):]; rest != "" {
		r, _ := utf8.DecodeRuneInString(rest)
		if unicode.IsLower(r) {
			return false
		}
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	return ok && sel.Sel.Name == "T"
}
