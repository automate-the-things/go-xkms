package buildgates

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The checks below hold the PKCS#11 module group gate itself to its promise:
// it fails when the target does not run each group as its own go test, and it
// counts every top-level test the target's go test could build (#2991).

const pkcs11GateGoodRecipe = "\t$(call run_with_server,$(PKCS11_MODULE_TEST_CMDS),integration-test-pkcs11-module)\n"

func pkcs11GateInvocation(tags, pkg, timeout, run string) string {
	return "PKCS11_MODULE=/m XKMS_PKCS11_TOKEN_LABEL=t go test -v -tags='" + tags + "' " + pkg + " -timeout " + timeout + " -run '" + run + "'"
}

func TestPKCS11ModuleRecipeProblemsCatchesARecipeThatDoesNotRunTheGroups(t *testing.T) {
	groups := []string{"^TestA", "^TestB"}
	pkg := "./" + pkcs11ModuleSuiteDir + "/..."
	tags := "codec_cbor,codec_json,integration," + strings.ReplaceAll(pkcs11ModuleGateExtraTags, " ", ",")
	good := pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
		pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true"

	if problems := pkcs11ModuleRecipeProblems(pkcs11GateGoodRecipe, good, groups); len(problems) != 0 {
		t.Errorf("a recipe that runs each group as its own go test was refused: %q", problems)
	}
	once := pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " -count=1 && " +
		pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true"
	if problems := pkcs11ModuleRecipeProblems(pkcs11GateGoodRecipe, once, groups); len(problems) != 0 {
		t.Errorf("a recipe whose group runs each test once with -count=1 was refused: %q", problems)
	}

	bad := map[string]struct{ recipe, expanded string }{
		"the group loop only in a comment, one go test for the whole suite": {
			recipe: "\t# $(foreach group,$(PKCS11_MODULE_TEST_GROUPS), -run '$(group)')\n" +
				"\t$(call run_with_server,$(GO) test -tags='$(call go_tags,integration)' ./" + pkcs11ModuleSuiteDir + "/... -timeout $(PKCS11_TEST_TIMEOUT),integration-test-pkcs11-module)\n",
			expanded: good,
		},
		"the command list not the one run_with_server runs": {
			recipe:   "\t@echo $(PKCS11_MODULE_TEST_CMDS)\n" + pkcs11GateGoodRecipe,
			expanded: good,
		},
		"one invocation for two groups": {
			recipe:   pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && true",
		},
		"groups joined with ; so a failing group is masked": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " ; " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " ; true",
		},
		"a group's -run pattern is not its own": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && true",
		},
		"a group shares no PKCS11_TEST_TIMEOUT budget": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation(tags, pkg, "60m", "^TestB") + " && true",
		},
		"a group runs another package": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation(tags, "./test/integration/other/...", pkcs11ModuleGateTimeout, "^TestB") + " && true",
		},
		"a group built without the integration tag": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation("codec_cbor", pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true",
		},
		"a group built without the extra GO_BUILD_TAGS": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation("codec_cbor,codec_json,integration", pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true",
		},
		"a group built with only one of the extra GO_BUILD_TAGS": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation("integration,pkcs11gate_extra_a", pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true",
		},
		"a group runs no test (-count=0)": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " -count=0 && true",
		},
		"a group runs each test twice (-count=2)": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " -count=2 && " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true",
		},
		"a group sets -count twice": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " -count=1 -count=3 && " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " && true",
		},
		"a group skips tests": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " -skip 'TestB1' && true",
		},
		"the list does not end in true": {
			recipe: pkcs11GateGoodRecipe,
			expanded: pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestA") + " && " +
				pkcs11GateInvocation(tags, pkg, pkcs11ModuleGateTimeout, "^TestB") + " ||",
		},
	}
	for name, c := range bad {
		t.Run(name, func(t *testing.T) {
			if problems := pkcs11ModuleRecipeProblems(c.recipe, c.expanded, groups); len(problems) == 0 {
				t.Errorf("accepted:\nrecipe:\n%s\nexpanded:\n%s", c.recipe, c.expanded)
			}
		})
	}
}

func TestIntegrationTestNamesCountsTestsExtraTagsBuild(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, build, test string) {
		t.Helper()
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		src := "//go:build " + build + "\n\npackage module\n\nimport \"testing\"\n\nfunc " + test + "(t *testing.T) {}\n"
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("plain_test.go", "integration", "TestPlain")
	write("tool_test.go", "integration && pkcs11 && pkcs11_tool", "TestTool")
	write("conformance/core_test.go", "integration && conformance", "TestSub")
	write("unit_test.go", "!integration", "TestUnit")
	write("testdata/data_test.go", "integration", "TestData")
	write("_hidden/hidden_test.go", "integration", "TestHidden")

	got, _ := integrationTestNames(t, dir)
	slices.Sort(got)
	want := []string{"TestPlain", "TestSub", "TestTool"}
	if !slices.Equal(got, want) {
		t.Errorf("integrationTestNames = %s, want %s", strings.Join(got, " "), strings.Join(want, " "))
	}
}

// TestIntegrationTestNamesNamesTestsItCannotPlace holds the gate to failing by
// name on a TestXxx function it cannot read as a test: go test runs a test
// whose *T comes from a dot-imported testing package, so the gate counts it,
// and a test whose parameter is some other type, such as an alias of
// testing.T, is reported as unplaced, never left out of the count in silence.
func TestIntegrationTestNamesNamesTestsItCannotPlace(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, src string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, rel), []byte("//go:build integration\n\npackage module\n\n"+src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("plain_test.go", "import \"testing\"\n\nfunc TestPlain(t *testing.T) {}\n\nfunc TestMain(m *testing.M) {}\n\nfunc helper(t *testing.T) {}\n\nfunc Testable() {}\n")
	write("dot_test.go", "import . \"testing\"\n\nfunc TestDot(t *T) {}\n")
	write("alias_test.go", "import \"testing\"\n\ntype TT = testing.T\n\nfunc TestAlias(t *TT) {}\n\nfunc TestValue(t testing.T) {}\n\nfunc TestNoArg() {}\n\nfunc TestTwo(a, b *testing.T) {}\n\nfunc TestResult(t *testing.T) error { return nil }\n\nfunc TestGeneric[P any](t *testing.T) {}\n")

	names, unplaced := integrationTestNames(t, dir)
	slices.Sort(names)
	slices.Sort(unplaced)
	if want := []string{"TestDot", "TestPlain"}; !slices.Equal(names, want) {
		t.Errorf("integrationTestNames names = %s, want %s", strings.Join(names, " "), strings.Join(want, " "))
	}
	if want := []string{"TestAlias", "TestGeneric", "TestNoArg", "TestResult", "TestTwo", "TestValue"}; !slices.Equal(unplaced, want) {
		t.Errorf("integrationTestNames unplaced = %s, want %s", strings.Join(unplaced, " "), strings.Join(want, " "))
	}
}
