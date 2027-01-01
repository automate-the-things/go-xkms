package buildgates

import (
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// The handbook's testing-guidelines.md section 4 mapping (Tenant rulings 1170
// and 1171): a feature is a directory test/integration/<feature>/ holding
// _test.go files, run by `make integration-test-<feature>`, either through the
// integration-test-% pattern rule or an explicit rule that runs that
// directory. scripts/touched-features.sh reads the same mapping, so these
// tests keep the Makefile and the tree from drifting apart.

var (
	explicitIntegrationRule = regexp.MustCompile(`(?m)^(integration-test-[a-z0-9-]+):`)
	makeVarAssign           = regexp.MustCompile(`(?m)^([A-Za-z0-9_]+)\s*[:?+]?=\s*(.*)$`)
	makeVarRef              = regexp.MustCompile(`\$[({]([A-Za-z0-9_]+)[)}]`)
	integrationPathRef      = regexp.MustCompile(`((?:[A-Za-z0-9_.-]+/)*)test/integration/([A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)`)
	integrationDirCall      = regexp.MustCompile(`\$\(call integration_dir,([A-Za-z0-9_.-]+)\)`)
	makeDashC               = regexp.MustCompile(`\$\(MAKE\)[^\n;&|]*?\s-C\s+([^\s;&|]+)`)
	makeConditional         = regexp.MustCompile(`^(ifeq|ifneq|ifdef|ifndef|else|endif)\b`)
	recipeCd                = regexp.MustCompile(`\bcd\s+([^\s;&|]+)`)
)

// integrationFeatureDirs returns the directories directly under
// test/integration/ that hold _test.go files at any depth.
func integrationFeatureDirs(t *testing.T) []string {
	t.Helper()
	root := filepath.Join(repoRoot, "test", "integration")
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatalf("read test/integration: %v", err)
	}
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		hasTest := false
		err := filepath.WalkDir(filepath.Join(root, e.Name()), func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), "_test.go") {
				hasTest = true
				return fs.SkipAll
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk test/integration/%s: %v", e.Name(), err)
		}
		if hasTest {
			dirs = append(dirs, e.Name())
		}
	}
	sort.Strings(dirs)
	return dirs
}

// makeRecipe returns the recipe lines of the first rule for target (tab
// lines and the ifeq/else/endif lines between them), skipping target-specific
// variable assignments, and whether the rule exists.
func makeRecipe(makefile, target string) (string, bool) {
	lines := strings.Split(makefile, "\n")
	for i, line := range lines {
		rest, ok := strings.CutPrefix(line, target+":")
		if !ok || pullTargetVar.MatchString(rest) {
			continue
		}
		var b strings.Builder
		for _, r := range lines[i+1:] {
			if !strings.HasPrefix(r, "\t") && !makeConditional.MatchString(r) {
				break
			}
			b.WriteString(r)
			b.WriteString("\n")
		}
		return b.String(), true
	}
	return "", false
}

// integrationRuleText returns the recipe of target plus the recipes of its
// integration-test-* prerequisites, recursively: integration-test-storage
// runs test/integration/storage through integration-test-storage-file.
func integrationRuleText(makefile, target string, seen map[string]bool) string {
	if seen[target] {
		return ""
	}
	seen[target] = true
	recipe, _ := makeRecipe(makefile, target)
	prereqs, _ := makePrerequisites(makefile, target)
	for _, p := range prereqs {
		if strings.HasPrefix(p, "integration-test-") {
			recipe += integrationRuleText(makefile, p, seen)
		}
	}
	return recipe
}

// expandMakeVars substitutes simple Makefile variables (NAME := value) into
// text, a few levels deep, so a recipe that runs a directory through a
// variable still names it.
func expandMakeVars(makefile, text string) string {
	vars := map[string]string{}
	for _, m := range makeVarAssign.FindAllStringSubmatch(makefile, -1) {
		if _, seen := vars[m[1]]; !seen {
			vars[m[1]] = m[2]
		}
	}
	for range 4 {
		text = makeVarRef.ReplaceAllStringFunc(text, func(ref string) string {
			if v, ok := vars[makeVarRef.FindStringSubmatch(ref)[1]]; ok {
				return v
			}
			return ref
		})
	}
	return text
}

// explicitIntegrationTargets returns the explicit integration-test-<name>
// rules of the Makefile, without the integration-test-% pattern rule.
func explicitIntegrationTargets(makefile string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range explicitIntegrationRule.FindAllStringSubmatch(makefile, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// integrationDirExists reports whether <prefix>test/integration/<name> (the
// whole test/integration tree for "...") exists. A bare path resolves
// against the repository root or a directory the recipe changes into
// (`cd xkey && go test ./test/integration/uhid/...`).
func integrationDirExists(root, prefix, name string, cdDirs []string) bool {
	// The whole path counts (pkcs11/module, not pkcs11); only a recursive
	// /... suffix is dropped. A named file (a suite's compose file) must
	// exist too.
	name = strings.TrimSuffix(name, "/...")
	bases := []string{prefix}
	if prefix == "" || prefix == "./" {
		bases = append([]string{""}, cdDirs...)
	}
	for _, b := range bases {
		rel := filepath.Join(b, "test", "integration")
		if name != "..." {
			rel = filepath.Join(rel, name)
		}
		if _, err := os.Stat(filepath.Join(root, rel)); err == nil {
			return true
		}
	}
	return false
}

func TestMakefileIntegrationPatternRuleRunsIntegrationDir(t *testing.T) {
	mk := readMakefile(t)
	recipe, ok := makeRecipe(mk, "integration-test-%")
	if !ok {
		t.Fatal("Makefile has no integration-test-% pattern rule")
	}
	if !strings.Contains(recipe, "$(call integration_dir,$*)") {
		t.Errorf("integration-test-%% must run $(call integration_dir,$*), the test/integration/<feature> directory; recipe:\n%s", recipe)
	}
	if !strings.Contains(mk, "integration_dir = ") || !strings.Contains(mk, "./test/integration/$(1)") {
		t.Error("Makefile must define integration_dir as ./test/integration/$(1)")
	}
}

func TestEveryIntegrationFeatureDirHasATarget(t *testing.T) {
	mk := readMakefile(t)
	dirs := integrationFeatureDirs(t)
	if len(dirs) == 0 {
		t.Fatal("no directory under test/integration/ holds _test.go files")
	}
	delegated := map[string]string{}
	for _, d := range dirs {
		if _, explicit := makeRecipe(mk, "integration-test-"+d); explicit {
			delegated[d] = composeGoTests(t, d)
		}
	}
	for _, d := range featureDirsNotRun(mk, dirs, nestedIntegrationSuites(t), delegated) {
		t.Errorf("test/integration/%s holds _test.go files but the explicit integration-test-%s rule shadows the pattern rule and never runs go test on that directory (nor do the Compose files it runs)", d, d)
	}
}

// featureDirsNotRun returns the feature dirs whose explicit
// integration-test-<d> rule shadows the pattern rule without running go test
// on test/integration/<d> (or, for a rule that hands off to Compose, without
// the Compose files in delegated[d] running it).
func featureDirsNotRun(mk string, dirs, suites []string, delegated map[string]string) []string {
	var missing []string
	for _, d := range dirs {
		target := "integration-test-" + d
		if _, explicit := makeRecipe(mk, target); !explicit {
			continue // the integration-test-% pattern rule runs test/integration/<d>
		}
		// The rule runs the feature when go test covers its directory or one
		// of its nested suites (a feature whose tests all sit in suites).
		runs := []string{d}
		for _, s := range suites {
			if strings.HasPrefix(s, d+"/") {
				runs = append(runs, s)
			}
		}
		text := expandMakeVars(mk, integrationRuleText(mk, target, map[string]bool{}))
		run := false
		for _, s := range runs {
			if goTestCovers(text, s) || (strings.Contains(text, "compose") && goTestCovers(delegated[d], s)) || rootSuiteCovers(mk, target, text, s) {
				run = true
				break
			}
		}
		if !run {
			missing = append(missing, d)
		}
	}
	return missing
}

// rootSuiteCovers reports whether target compiles the suite dir in its own
// <target>-build rule (go test -c -o <binary>) and runs that same binary
// through scripts/run-root-suite.sh. The build alone runs nothing, so it does
// not count, nor does a run of some other binary. text is target's expanded
// recipe.
func rootSuiteCovers(mk, target, text, dir string) bool {
	run := regexp.MustCompile(`\bbash scripts/run-root-suite\.sh ` + regexp.QuoteMeta(target) + ` ([^\s,]+)`).FindStringSubmatch(text)
	startsBuild := regexp.MustCompile(`\$\(MAKE\)[^\n;&|]*\s` + regexp.QuoteMeta(target+"-build") + `\s`).MatchString(text)
	if run == nil || !startsBuild {
		return false
	}
	recipe, _ := makeRecipe(mk, target+"-build")
	build := expandMakeVars(mk, recipe)
	return strings.Contains(build, " -o "+run[1]+" ") && goTestCovers(build, dir)
}

// TestFeatureDirGateNeedsARunningCommand proves a directory mention alone
// (an echo, a cd into it without go test after, or a go test on a similarly
// prefixed directory) does not satisfy the explicit-target gate, while a go
// test on the suite (from the root or after a cd into it), or Compose files
// that run it, do. A suite compiled in a -build rule counts only when the
// target starts that build and runs its binary as root.
func TestFeatureDirGateNeedsARunningCommand(t *testing.T) {
	mk := "integration-test-%:\n" +
		"\tgo test -tags \"integration $*\" ./test/integration/$*\n" +
		"\n" +
		"integration-test-signing:\n" +
		"\techo ./test/integration/signing\n" +
		"\n" +
		"integration-test-sign:\n" +
		"\tgo test -tags integration ./test/integration/signing\n" +
		"\n" +
		"integration-test-runs:\n" +
		"\tgo test -tags integration ./test/integration/runs\n" +
		"\n" +
		"integration-test-composed:\n" +
		"\tdocker compose -f test/integration/composed/docker-compose.yml up --exit-code-from tests\n" +
		"\n" +
		"integration-test-echoed:\n" +
		"\tdocker compose -f test/integration/echoed/docker-compose.yml up --exit-code-from tests\n" +
		"\n" +
		"integration-test-nested:\n" +
		"\tgo test -tags integration ./test/integration/nested/inner/...\n" +
		"\n" +
		"integration-test-cdonly:\n" +
		"\tcd test/integration/cdonly && ls\n" +
		"\n" +
		"integration-test-cdtrue:\n" +
		"\tcd ./test/integration/cdtrue; true\n" +
		"\n" +
		"integration-test-cdvet:\n" +
		"\tcd test/integration/cdvet && go vet ./...\n" +
		"\n" +
		"integration-test-cdprefixed:\n" +
		"\tcd test/integration/cdpre && go test ./...\n" +
		"\n" +
		"integration-test-cdrun:\n" +
		"\tcd test/integration/cdrun && go test -tags integration ./...\n" +
		"\n" +
		"integration-test-cddot:\n" +
		"\tcd test/integration/cddot && go test -tags integration .\n" +
		"\n" +
		rootSuiteRules("rooted", "bash scripts/run-root-suite.sh integration-test-rooted bin/rooted.test", "$(MAKE) integration-test-rooted-build || exit 1") +
		rootSuiteRules("rootbuilt", "true", "$(MAKE) integration-test-rootbuilt-build || exit 1") +
		rootSuiteRules("rootother", "bash scripts/run-root-suite.sh integration-test-rootother bin/else.test", "$(MAKE) integration-test-rootother-build || exit 1") +
		rootSuiteRules("rootstale", "bash scripts/run-root-suite.sh integration-test-rootstale bin/rootstale.test", "true")
	delegated := map[string]string{
		"composed": "      go test -tags integration ./test/integration/composed",
		"echoed":   "",
	}
	dirs := []string{"signing", "sign", "runs", "composed", "echoed", "nested", "patterned", "cdonly", "cdtrue", "cdvet", "cdprefixed", "cdrun", "cddot", "rooted", "rootbuilt", "rootother", "rootstale"}
	got := featureDirsNotRun(mk, dirs, []string{"nested/inner"}, delegated)
	want := []string{"signing", "sign", "echoed", "cdonly", "cdtrue", "cdvet", "cdprefixed", "rootbuilt", "rootother", "rootstale"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("feature dirs not run = %q, want %q", got, want)
	}
}

// rootSuiteRules is a Makefile fragment: a -build rule that compiles the suite
// name to bin/<name>.test, and its target, which runs step, then run.
func rootSuiteRules(name, run, step string) string {
	target := "integration-test-" + name
	return target + "-build:\n" +
		"\tgo test -c -o bin/" + name + ".test ./test/integration/" + name + "\n" +
		"\n" +
		target + ":\n" +
		"\t" + step + "; " + run + "\n" +
		"\n"
}

// nestedIntegrationSuites returns the directories below a feature directory
// (test/integration/<feature>/<dir>, relative to test/integration) that hold
// _test.go files: nested suites a target has to run on their own.
func nestedIntegrationSuites(t *testing.T) []string {
	t.Helper()
	root := filepath.Join(repoRoot, "test", "integration")
	seen := map[string]bool{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "testdata" || strings.HasPrefix(d.Name(), "_") || strings.HasPrefix(d.Name(), ".")) {
			return fs.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, filepath.Dir(p))
		if err != nil {
			return err
		}
		if strings.Contains(filepath.ToSlash(rel), "/") {
			seen[filepath.ToSlash(rel)] = true
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk test/integration: %v", err)
	}
	out := make([]string, 0, len(seen))
	for d := range seen {
		out = append(out, d)
	}
	sort.Strings(out)
	return out
}

var (
	goTestCommand = regexp.MustCompile(`(^|[^A-Za-z0-9_])(go|\$\(GO\))\s+test(\s|$)`)
	goTestPath    = regexp.MustCompile(`(\S*?)test/integration/([A-Za-z0-9_.\-/]*)`)
	shellCmdSep   = regexp.MustCompile(`&&|;|\|\|`)
	// A YAML key or a Dockerfile instruction ends a folded go test command.
	composeKeyOrInstr = regexp.MustCompile(`^\s*([A-Za-z_][\w-]*:(\s|$)|-\s|[A-Z]+\s)`)
	shellCd           = regexp.MustCompile(`^[\s@(]*(?:\$\(call\s+[A-Za-z0-9_\-]+\s*,[\s@(]*)?cd\s+(\S+)`)
)

// goTestCovers reports whether a go test command in recipe runs the nested
// suite dir (relative to test/integration): it tests dir itself, or a parent
// of it with /... (test/integration/pkcs11 alone does not run
// test/integration/pkcs11/module).
func goTestCovers(recipe, dir string) bool {
	recipe = integrationDirCall.ReplaceAllString(recipe, "./test/integration/$1")
	recipe = strings.ReplaceAll(recipe, "\\\n", " ")
	for _, line := range strings.Split(recipe, "\n") {
		// Each recipe line is its own shell, starting at the repo root; a
		// cd moves later commands (cd xkey: into another module). A cd
		// alone runs nothing: only a go test after it counts.
		cwd := "."
		for _, seg := range shellCmdSep.Split(line, -1) {
			if m := shellCd.FindStringSubmatch(seg); m != nil {
				dest := strings.Trim(m[1], `"'`)
				if strings.HasPrefix(dest, "/") || strings.HasPrefix(dest, "$") {
					cwd = "."
				} else {
					cwd = path.Join(cwd, dest)
				}
				continue
			}
			if !goTestCommand.MatchString(seg) {
				continue
			}
			for _, m := range goTestPath.FindAllStringSubmatch(seg, -1) {
				lead := strings.TrimLeft(m[1], `"'(`)
				rel := "test/integration/" + m[2]
				if !strings.HasPrefix(lead, "/") && !strings.HasPrefix(lead, "$") {
					rel = path.Join(cwd, lead, rel)
				}
				if suiteCovered(rel, dir) {
					return true
				}
			}
			// A relative package (./..., .) runs from the directory a cd
			// moved into: cd test/integration/<dir> && go test ./...
			for _, f := range strings.Fields(seg) {
				f = strings.Trim(f, `"'()`)
				if f == "." || strings.HasPrefix(f, "./") || strings.HasPrefix(f, "../") {
					if suiteCovered(path.Join(cwd, f), dir) {
						return true
					}
				}
			}
		}
	}
	return false
}

// suiteCovered reports whether go test on the repo-relative package pattern
// rel runs the suite dir (relative to test/integration): rel is dir itself,
// or dir or a parent of it with /..., compared as whole path elements.
func suiteCovered(rel, dir string) bool {
	p, ok := strings.CutPrefix(rel, "test/integration/")
	if !ok {
		return false
	}
	p = strings.TrimSuffix(p, "/")
	if p == "..." {
		return true
	}
	if q, rec := strings.CutSuffix(p, "/..."); rec {
		return dir == q || strings.HasPrefix(dir, q+"/")
	}
	return p == dir
}

// TestEveryNestedIntegrationSuiteIsRun: a nested suite
// test/integration/<feature>/<dir> runs under make integration-test-<feature>
// only when that target (the pattern rule's <feature>/..., or an explicit
// rule and its prerequisites) runs go test on it or a parent with /...;
// scripts/touched-features.sh prints ALL for a change to any other nested
// suite, so some explicit integration-test-* target must run it.
func TestEveryNestedIntegrationSuiteIsRun(t *testing.T) {
	mk := readMakefile(t)
	if _, ok := makeRecipe(mk, "integration-test-%"); !ok {
		t.Fatal("Makefile has no integration-test-% pattern rule")
	}
	suites := nestedIntegrationSuites(t)
	delegated := map[string]string{}
	for _, d := range suites {
		feat := strings.SplitN(d, "/", 2)[0]
		if _, ok := delegated[feat]; !ok {
			delegated[feat] = composeGoTests(t, feat)
		}
	}
	missing := map[string]bool{}
	for _, d := range nestedSuitesWithoutRunner(mk, suites, delegated) {
		missing[d] = true
		if _, known := unrunNestedSuites[d]; !known {
			t.Errorf("test/integration/%s holds _test.go files but neither integration-test-%s (nor the Compose files it runs) nor any explicit integration-test-* target runs go test on it (or a parent with /...)", d, strings.SplitN(d, "/", 2)[0])
		}
	}
	for d := range unrunNestedSuites {
		if !missing[d] {
			t.Errorf("unrunNestedSuites lists %s, which a target now runs (or which is gone): drop the entry", d)
		}
	}
}

// unrunNestedSuites are the nested suites no make target runs today, each
// with the reason. The gate fails when one gains a runner, so the list only
// shrinks.
var unrunNestedSuites = map[string]string{
	"challenges/dns01":  "its own Compose stack (dns01/docker-compose.dns01.yml) builds against the pre-merge go-trusted-ca checkout; integration-test-challenges leaves it out (Makefile comment)",
	"challenges/http01": "its own Compose stack (http01/docker-compose.http01.yml) builds against the pre-merge go-trusted-ca checkout; integration-test-challenges leaves it out (Makefile comment)",
}

// composeGoTests returns the go test commands in the docker-compose.yml and
// Dockerfile of test/integration/<feat>, the files a target that delegates
// to Compose runs, one command per line (a folded YAML command joined).
func composeGoTests(t *testing.T, feat string) string {
	t.Helper()
	var out []string
	entries, err := os.ReadDir(filepath.Join(repoRoot, "test", "integration", feat))
	if err != nil {
		t.Fatalf("read test/integration/%s: %v", feat, err)
	}
	// An exec-form CMD ["go", "test", ...] reads as one shell command.
	execForm := strings.NewReplacer(`", "`, " ", `","`, " ")
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasPrefix(name, "docker-compose") && !strings.HasPrefix(name, "Dockerfile") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(repoRoot, "test", "integration", feat, name))
		if err != nil {
			t.Fatalf("read test/integration/%s/%s: %v", feat, name, err)
		}
		lines := strings.Split(execForm.Replace(string(b)), "\n")
		for i := 0; i < len(lines); i++ {
			if !goTestCommand.MatchString(lines[i]) {
				continue
			}
			cmd := lines[i]
			for i+1 < len(lines) && strings.TrimSpace(lines[i+1]) != "" && !composeKeyOrInstr.MatchString(lines[i+1]) {
				i++
				cmd += " " + strings.TrimSpace(lines[i])
			}
			out = append(out, cmd)
		}
	}
	return strings.Join(out, "\n")
}

// nestedSuitesWithoutRunner returns the nested suites (dirs relative to
// test/integration) that neither their feature's target nor any explicit
// integration-test-* target of mk runs go test on. delegated maps a feature
// to the go test commands of its Compose files, which count for a target
// that runs docker compose.
func nestedSuitesWithoutRunner(mk string, suites []string, delegated map[string]string) []string {
	pattern, _ := makeRecipe(mk, "integration-test-%")
	targets := explicitIntegrationTargets(mk)
	var missing []string
	for _, d := range suites {
		feat := strings.SplitN(d, "/", 2)[0]
		target := "integration-test-" + feat
		var own string
		if _, explicit := makeRecipe(mk, target); explicit {
			own = expandMakeVars(mk, integrationRuleText(mk, target, map[string]bool{}))
		} else {
			own = strings.ReplaceAll(pattern, "$*", feat)
		}
		if goTestCovers(own, d) {
			continue
		}
		if strings.Contains(own, "compose") && goTestCovers(delegated[feat], d) {
			continue
		}
		runner := ""
		for _, tg := range targets {
			recipe, _ := makeRecipe(mk, tg)
			if goTestCovers(expandMakeVars(mk, recipe), d) {
				runner = tg
				break
			}
		}
		if runner == "" {
			missing = append(missing, d)
		}
	}
	return missing
}

// A recursive ./test/integration/... runner inside a nested module (cd xkey)
// runs that module's suites, not the root's: a root nested suite with no
// runner of its own is still missing one.
func TestNestedSuiteGateIgnoresNestedModuleRunners(t *testing.T) {
	mk := "integration-test-%:\n" +
		"\tgo test -tags \"integration $*\" ./test/integration/$*\n" +
		"\n" +
		"integration-test-xkey-fido2:\n" +
		"\tcd xkey && go test -tags integration ./test/integration/...\n" +
		"\n" +
		"integration-test-xkey-wrapped:\n" +
		"\t$(call run_in_devcontainer,cd xkey && go test -tags integration ./test/integration/...,integration-test-xkey-wrapped)\n" +
		"\n" +
		"integration-test-pkcs11-module:\n" +
		"\tgo test -tags integration ./test/integration/pkcs11/module\n"
	got := nestedSuitesWithoutRunner(mk, []string{"challenges/dns01", "pkcs11/module"}, nil)
	if len(got) != 1 || got[0] != "challenges/dns01" {
		t.Errorf("nested suites without a runner = %q, want [challenges/dns01] (xkey's runner covers only xkey suites)", got)
	}
}

func TestExplicitIntegrationTargetsNameExistingDirs(t *testing.T) {
	mk := readMakefile(t)
	if len(explicitIntegrationTargets(mk)) == 0 {
		t.Fatal("Makefile has no explicit integration-test-<name> rule")
	}
	for _, msg := range missingIntegrationRefs(mk, repoRoot) {
		t.Error(msg)
	}
}

// missingIntegrationRefs returns a message for each path under
// test/integration, integration_dir call or $(MAKE) -C directory that an
// explicit integration-test-* recipe of mk names and root does not hold.
func missingIntegrationRefs(mk, root string) []string {
	var out []string
	for _, target := range explicitIntegrationTargets(mk) {
		recipe, _ := makeRecipe(mk, target)
		text := expandMakeVars(mk, recipe)
		var cdDirs []string
		for _, m := range recipeCd.FindAllStringSubmatch(text, -1) {
			if !strings.Contains(m[1], "test/integration") && !strings.Contains(m[1], "$") {
				cdDirs = append(cdDirs, m[1])
			}
		}
		for _, m := range integrationPathRef.FindAllStringSubmatch(text, -1) {
			if !integrationDirExists(root, m[1], m[2], cdDirs) {
				out = append(out, fmt.Sprintf("%s names %stest/integration/%s, which does not exist", target, m[1], m[2]))
			}
		}
		for _, m := range integrationDirCall.FindAllStringSubmatch(text, -1) {
			if !integrationDirExists(root, "", m[1], nil) {
				out = append(out, fmt.Sprintf("%s calls integration_dir,%s; test/integration/%s does not exist", target, m[1], m[1]))
			}
		}
		for _, m := range makeDashC.FindAllStringSubmatch(text, -1) {
			if strings.Contains(m[1], "$") {
				continue
			}
			if fi, err := os.Stat(filepath.Join(root, m[1])); err != nil || !fi.IsDir() {
				out = append(out, fmt.Sprintf("%s delegates to $(MAKE) -C %s, which is not a directory", target, m[1]))
			}
		}
	}
	return out
}

// A target naming a nested suite (test/integration/pkcs11/module) is checked
// against that whole path, not just its feature directory.
func TestIntegrationRefsCheckTheWholePath(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "test", "integration", "pkcs11"), 0o755); err != nil {
		t.Fatal(err)
	}
	mk := "integration-test-pkcs11-module:\n" +
		"\tgo test -tags integration ./test/integration/pkcs11/module\n" +
		"\n" +
		"integration-test-pkcs11-all:\n" +
		"\tgo test -tags integration ./test/integration/pkcs11/...\n"
	got := missingIntegrationRefs(mk, root)
	if len(got) != 1 || !strings.Contains(got[0], "integration-test-pkcs11-module") || !strings.Contains(got[0], "pkcs11/module") {
		t.Errorf("missing refs = %q, want one for integration-test-pkcs11-module naming test/integration/pkcs11/module", got)
	}
}

func TestMakefileHasTestPkgTarget(t *testing.T) {
	mk := readMakefile(t)
	recipe, ok := makeRecipe(mk, "test-pkg")
	if !ok {
		t.Fatal("Makefile has no test-pkg rule (handbook testing-guidelines.md section 4: make test-pkg PKG=<dir>)")
	}
	if !strings.Contains(recipe, "$(GO) test") || !strings.Contains(recipe, "./$(PKG)") {
		t.Errorf("test-pkg must run $(GO) test on ./$(PKG); recipe:\n%s", recipe)
	}
}

// TestMakefileTestPkgUsesUnitTestTags: make test-pkg runs a package's unit
// tests, so it passes the unit-test tag set (TEST_FLAGS, built from
// TEST_TAGS: tpm_simulator, frost) and not the build tags of TAG_FLAGS;
// touched-packages.sh reads imports under the same tags.
func TestMakefileTestPkgUsesUnitTestTags(t *testing.T) {
	mk := readMakefile(t)
	recipe, ok := makeRecipe(mk, "test-pkg")
	if !ok {
		t.Fatal("Makefile has no test-pkg rule")
	}
	for _, line := range strings.Split(recipe, "\n") {
		if !strings.Contains(line, "$(GO) test") {
			continue
		}
		if !strings.Contains(line, "$(TEST_FLAGS)") && !strings.Contains(line, "$(TEST_TAGS)") {
			t.Errorf("test-pkg must pass the unit-test tags ($(TEST_FLAGS) or $(TEST_TAGS)); line:\n%s", line)
		}
		if strings.Contains(line, "$(TAG_FLAGS)") {
			t.Errorf("test-pkg passes $(TAG_FLAGS), the build tags, not the unit-test tags; line:\n%s", line)
		}
		return
	}
	t.Errorf("test-pkg has no $(GO) test line; recipe:\n%s", recipe)
}

// Before a push a lane runs `scripts/touched-features <base> <tip>` and then
// `make integration-test-feature FEATURE=<feature>` for each line it prints.
// The command never prints ALL: a change no feature maps to names every
// feature, and a docs-only change names none.

var needDeviceAssign = regexp.MustCompile(`(?m)^INTEGRATION_FEATURES_NEED_DEVICE[ \t]*[:+]?=[ \t]*(.*)$`)

// touchedFeaturesOn runs script (relative to the repository root) on a
// two-commit history whose second commit changes only path. The history
// lives in a throwaway git directory and the work tree is the repository's
// own, so the features the script derives are this tree's.
func touchedFeaturesOn(t *testing.T, script, path string) []string {
	t.Helper()
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatal(err)
	}
	gitDir := filepath.Join(t.TempDir(), "r", ".git")
	env := append(os.Environ(),
		"GIT_DIR="+gitDir, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.invalid",
		"GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.invalid")
	git := func(stdin string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "commit.gpgsign=false"}, args...)...)
		cmd.Env = env
		cmd.Dir = filepath.Dir(filepath.Dir(gitDir))
		cmd.Stdin = strings.NewReader(stdin)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("git %v: %v", args, err)
		}
		return strings.TrimSpace(string(out))
	}
	if err := os.MkdirAll(filepath.Dir(gitDir), 0o755); err != nil {
		t.Fatal(err)
	}
	git("", "init", "-q", filepath.Dir(gitDir))
	var commits []string
	for i, content := range []string{"before\n", "after\n"} {
		blob := git(content, "hash-object", "-w", "--stdin")
		git("", "update-index", "--add", "--cacheinfo", "100644,"+blob+","+path)
		tree := git("", "write-tree")
		args := []string{"commit-tree", tree, "-m", fmt.Sprintf("c%d", i)}
		if len(commits) > 0 {
			args = append(args, "-p", commits[0])
		}
		commits = append(commits, git("", args...))
	}
	cmd := exec.Command(filepath.Join(root, script), commits[0], commits[1])
	cmd.Env = append(env, "GIT_WORK_TREE="+root)
	cmd.Dir = root
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s on a change to %s: %v", script, path, err)
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// TestTouchedFeaturesExpandsAll: on a change no feature maps to (the
// Makefile) scripts/touched-features prints every feature, sorted, and no
// ALL line; scripts/touched-features.sh without --expand-all still prints
// ALL for its existing callers.
func TestTouchedFeaturesExpandsAll(t *testing.T) {
	got := touchedFeaturesOn(t, "scripts/touched-features", "Makefile")
	want := integrationFeatureDirs(t)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("scripts/touched-features on a Makefile-only change printed %q, want every feature %q", got, want)
	}
	if legacy := touchedFeaturesOn(t, "scripts/touched-features.sh", "Makefile"); strings.Join(legacy, "\n") != "ALL" {
		t.Errorf("scripts/touched-features.sh without --expand-all printed %q on a Makefile-only change, want ALL", legacy)
	}
}

// TestTouchedFeaturesDocsOnlyPrintsNothing: a docs-only change is a mapped
// change with no features.
func TestTouchedFeaturesDocsOnlyPrintsNothing(t *testing.T) {
	for _, p := range []string{"docs/testing/README.md", ".changelog/unreleased/x.md", "README.md"} {
		if got := touchedFeaturesOn(t, "scripts/touched-features", p); len(got) != 0 {
			t.Errorf("scripts/touched-features on a change to %s printed %q, want nothing", p, got)
		}
	}
}

// makeN runs make -n in the repository root and returns its output.
func makeN(args ...string) (string, error) {
	cmd := exec.Command("make", append([]string{"-n", "--no-print-directory", "-C", repoRoot}, args...)...)
	cmd.Env = append(os.Environ(), "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=")
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestEveryTouchedFeatureHasATarget: every feature scripts/touched-features
// can print resolves to integration-test-<feature>, through an explicit rule
// or the integration-test-% pattern, so make -n succeeds for it.
func TestEveryTouchedFeatureHasATarget(t *testing.T) {
	for _, f := range touchedFeaturesOn(t, "scripts/touched-features", "Makefile") {
		if out, err := makeN("integration-test-" + f); err != nil {
			t.Errorf("make -n integration-test-%s: %v\n%s", f, err, out)
		}
	}
}

// TestNeedDeviceFeaturesAreFeatures: every name in
// INTEGRATION_FEATURES_NEED_DEVICE is a feature, and integration-test-feature
// prints "SKIP <feature>: needs <device>" for it instead of running it.
func TestNeedDeviceFeaturesAreFeatures(t *testing.T) {
	mk := readMakefile(t)
	feats := map[string]bool{}
	for _, d := range integrationFeatureDirs(t) {
		feats[d] = true
	}
	var names []string
	for _, m := range needDeviceAssign.FindAllStringSubmatch(mk, -1) {
		names = append(names, strings.Fields(m[1])...)
	}
	if len(names) == 0 {
		t.Fatal("Makefile has no INTEGRATION_FEATURES_NEED_DEVICE names")
	}
	for _, n := range names {
		if !feats[n] {
			t.Errorf("INTEGRATION_FEATURES_NEED_DEVICE names %q, which is no test/integration/<feature> directory with tests", n)
			continue
		}
		out, err := makeN("integration-test-feature", "FEATURE="+n)
		if err != nil || !strings.Contains(out, "SKIP "+n+": needs ") {
			t.Errorf("make -n integration-test-feature FEATURE=%s: want a SKIP %s: needs <device> line, got err %v:\n%s", n, n, err, out)
		}
	}
}

// TestIntegrationTestFeatureTarget: integration-test-feature runs the named
// feature's target and refuses a missing or unknown FEATURE.
func TestIntegrationTestFeatureTarget(t *testing.T) {
	out, err := makeN("integration-test-feature", "FEATURE=software")
	if err != nil || !strings.Contains(out, "./pkg/backend/software/...") {
		t.Errorf("make -n integration-test-feature FEATURE=software must run the software suite; err %v:\n%s", err, out)
	}
	out, err = makeN("integration-test-feature", "FEATURE=pkcs8")
	if err != nil || !strings.Contains(out, "test/integration/pkcs8") {
		t.Errorf("make -n integration-test-feature FEATURE=pkcs8 must run the pkcs8 suite; err %v:\n%s", err, out)
	}
	for _, bad := range []string{"FEATURE=nope", "FEATURE=", "FEATURE=feature"} {
		out, err := makeN("integration-test-feature", bad)
		if err == nil || !strings.Contains(out, "integration-test-feature") {
			t.Errorf("make -n integration-test-feature %s must fail with a message naming integration-test-feature; err %v:\n%s", bad, err, out)
		}
	}
}

// TestStateKeySuiteRunsDirectForAFeature: the feature runner starts the state
// key suite itself, since its worker cannot start the privileged devcontainer,
// with the very command integration-test-state-key-provider runs in there.
func TestStateKeySuiteRunsDirectForAFeature(t *testing.T) {
	const suite = "./test/integration/state-key-provider/..."
	direct, err := makeN("integration-test-feature", "FEATURE=state-key-provider")
	if err != nil {
		t.Fatalf("make -n integration-test-feature FEATURE=state-key-provider: %v\n%s", err, direct)
	}
	if strings.Contains(direct, "devcontainer") {
		t.Errorf("make -n integration-test-feature FEATURE=state-key-provider must start no devcontainer:\n%s", direct)
	}
	command := ""
	for _, line := range strings.Split(direct, "\n") {
		if goTestCommand.MatchString(line) && strings.Contains(line, suite) {
			command = strings.TrimSpace(line)
		}
	}
	if command == "" {
		t.Fatalf("make -n integration-test-feature FEATURE=state-key-provider prints no go test of %s:\n%s", suite, direct)
	}
	if !strings.Contains(command, " -count=1 ") {
		t.Errorf("the state key suite must run with -count=1: %s", command)
	}
	target, err := makeN("integration-test-state-key-provider")
	if err != nil || !strings.Contains(target, "up -d devcontainer") {
		t.Errorf("make -n integration-test-state-key-provider must use the devcontainer; err %v:\n%s", err, target)
	}
	if !strings.Contains(target, command) {
		t.Errorf("integration-test-state-key-provider does not run the feature runner's command %q:\n%s", command, target)
	}
}
