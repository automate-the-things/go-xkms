package buildgates

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// A CI integration shard pulls only the handed-over images its own suites
// start (IT_IMAGES.<suite> in the Makefile), not every image the
// integration-images job built. These tests derive each suite's images from
// the compose files its recipe uses and fail when a suite's list lacks one
// of them, so a suite cannot start an image its shard did not pull.

var (
	pullMakeCall   = regexp.MustCompile(`\$\(call[ \t]+([A-Za-z0-9_]+)`)
	pullSubMake    = regexp.MustCompile(`\$\(MAKE\)((?:[ \t]+[-A-Za-z0-9_.=]+)+)`)
	pullComposeF   = regexp.MustCompile(`(?:^|\s)-f\s+(?:\$\(CURDIR\)/)?([^\s;'"]+\.ya?ml)`)
	pullComposeCd  = regexp.MustCompile(`\bcd\s+(?:\$\(CURDIR\)/)?([^\s;&|]+)\s*&&`)
	pullUsesComp   = regexp.MustCompile(`\$\(call compose,|docker compose\b`)
	pullComposeImg = regexp.MustCompile(`(?m)^\s*image:\s*["']?([a-z0-9._/-]+):`)
	pullTargetVar  = regexp.MustCompile(`^\s*(export\s+)?[A-Za-z0-9_.]+\s*(:=|\?=|\+=|=)`)
)

// suiteRuleRecipe returns the recipe of target's rule (its tab lines and the
// ifeq/else/endif lines between them), skipping target-specific variable
// assignments, and whether the rule exists.
func suiteRuleRecipe(mk, target string) (string, bool) {
	lines := strings.Split(mk, "\n")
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

// suiteImagesText returns the recipe of target, of every prerequisite and
// `$(MAKE) <target>` it runs, recursively, with the bodies of the macros it
// calls and its Makefile variables expanded.
func suiteImagesText(mk, target string, seen map[string]bool) string {
	if seen[target] {
		return ""
	}
	seen[target] = true
	recipe, ok := suiteRuleRecipe(mk, target)
	if !ok {
		return ""
	}
	text := expandMakeMacros(mk, recipe)
	prereqs, _ := makePrerequisites(mk, target)
	for _, p := range prereqs {
		text += suiteImagesText(mk, p, seen)
	}
	for _, m := range pullSubMake.FindAllStringSubmatch(text, -1) {
		for _, tok := range strings.Fields(m[1]) {
			if !strings.HasPrefix(tok, "-") && !strings.Contains(tok, "=") {
				text += suiteImagesText(mk, tok, seen)
			}
		}
	}
	return text
}

// expandMakeMacros appends the body of every `define` macro text calls (a
// macro's own calls included) and substitutes the Makefile's simple
// variables, a few levels deep.
func expandMakeMacros(mk, text string) string {
	added := map[string]bool{}
	for range 6 {
		for _, m := range pullMakeCall.FindAllStringSubmatch(text, -1) {
			if added[m[1]] {
				continue
			}
			added[m[1]] = true
			if body, ok := makeDefine(mk, m[1]); ok {
				text += "\n" + body
			}
		}
		text = expandMakeVars(mk, text)
	}
	return text
}

// suiteComposeFiles returns the compose files (repository-relative) text
// starts or runs: every `-f <file>` and the compose file of every directory
// a compose command runs in (`cd <dir> && ... compose`). A file that does
// not exist is a problem.
func suiteComposeFiles(root, text string) (files, problems []string) {
	add := func(f string) {
		f = filepath.Clean(f)
		if !slices.Contains(files, f) {
			files = append(files, f)
		}
	}
	for _, m := range pullComposeF.FindAllStringSubmatch(text, -1) {
		if _, err := os.Stat(filepath.Join(root, m[1])); err != nil {
			problems = append(problems, fmt.Sprintf("compose file %s does not exist", m[1]))
			continue
		}
		add(m[1])
	}
	for _, seg := range regexp.MustCompile(`[;\n]`).Split(text, -1) {
		// A directory a compose command runs in after the cd; an absolute
		// or unexpanded path is inside a container (`exec devcontainer
		// bash -c "cd /workspace && ..."`), not a compose project.
		loc := pullComposeCd.FindStringSubmatchIndex(seg)
		if loc == nil {
			continue
		}
		dir := seg[loc[2]:loc[3]]
		if strings.HasPrefix(dir, "/") || strings.HasPrefix(dir, "$") || !pullUsesComp.MatchString(seg[loc[1]:]) {
			continue
		}
		found := false
		for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yaml", "compose.yml"} {
			if _, err := os.Stat(filepath.Join(root, dir, name)); err == nil {
				add(filepath.Join(dir, name))
				found = true
				break
			}
		}
		if !found {
			problems = append(problems, fmt.Sprintf("no compose file in %s, where a compose command runs", dir))
		}
	}
	slices.Sort(files)
	return files, problems
}

// composeImageNames returns the repository names (no tag) of the images the
// compose file at path names.
func composeImageNames(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	var out []string
	for _, m := range pullComposeImg.FindAllStringSubmatch(string(data), -1) {
		if !slices.Contains(out, m[1]) {
			out = append(out, m[1])
		}
	}
	slices.Sort(out)
	return out, nil
}

// makeVarWords returns the words of Makefile variable name, its variable
// references expanded, and whether it is assigned.
func makeVarWords(mk, name string) ([]string, bool) {
	m := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `[ \t]*:?=[ \t]*(.*)$`).FindStringSubmatch(mk)
	if m == nil {
		return nil, false
	}
	return strings.Fields(expandMakeVars(mk, m[1])), true
}

// ciIntegrationSuites returns every suite the ci.yml integration groups run.
func ciIntegrationSuites(ci []byte) ([]string, error) {
	var wf shardWorkflow
	if err := yaml.Unmarshal(ci, &wf); err != nil {
		return nil, err
	}
	job, ok := wf.Jobs["integration"]
	if !ok {
		return nil, fmt.Errorf("ci.yml: no integration job")
	}
	var out []string
	for _, g := range job.Strategy.Matrix.Include {
		for _, s := range strings.Fields(g.Suites) {
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// suitePullImageProblems reports every suite of the CI integration groups
// whose IT_IMAGES.<suite> is missing, names an image outside
// INTEGRATION_IMAGE_NAMES, or lacks an image of INTEGRATION_IMAGE_NAMES that
// a compose file of its recipe names.
func suitePullImageProblems(root, mk string, ci []byte) []string {
	var problems []string
	names, ok := makeVarWords(mk, "INTEGRATION_IMAGE_NAMES")
	if !ok || len(names) == 0 {
		return []string{"Makefile: no INTEGRATION_IMAGE_NAMES (the images integration-images builds)"}
	}
	suites, err := ciIntegrationSuites(ci)
	if err != nil {
		return []string{err.Error()}
	}
	if len(suites) == 0 {
		return []string{"ci.yml: the integration groups run no suite"}
	}
	for _, s := range suites {
		declared, ok := makeVarWords(mk, "IT_IMAGES."+s)
		if !ok {
			problems = append(problems, fmt.Sprintf("Makefile: no IT_IMAGES.%s: its shard would pull every handed-over image", s))
			continue
		}
		for _, img := range declared {
			if !slices.Contains(names, img) {
				problems = append(problems, fmt.Sprintf("IT_IMAGES.%s names %s, which INTEGRATION_IMAGE_NAMES does not", s, img))
			}
		}
		files, fp := suiteComposeFiles(root, suiteImagesText(mk, s, map[string]bool{}))
		for _, p := range fp {
			problems = append(problems, s+": "+p)
		}
		for _, f := range files {
			imgs, err := composeImageNames(filepath.Join(root, f))
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: %v", s, err))
				continue
			}
			for _, img := range imgs {
				if slices.Contains(names, img) && !slices.Contains(declared, img) {
					problems = append(problems, fmt.Sprintf("%s starts %s (%s), which IT_IMAGES.%s does not name: its shard would not pull it", s, img, f, s))
				}
			}
		}
	}
	return problems
}

func TestIntegrationSuitesPullTheImagesTheirComposeFilesName(t *testing.T) {
	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range suitePullImageProblems(repoRoot, readMakefile(t), ci) {
		t.Error(p)
	}
}

// The pull target hands the shard's image list and the full list to the
// script, and builds the devcontainer image only when the shard's suites
// start it.
func TestIntegrationImagesPullTakesTheSuitesImages(t *testing.T) {
	mk := readMakefile(t)
	_, recipe, ok := makeRuleRecipe(mk, "integration-images-pull")
	if !ok {
		t.Fatal("Makefile has no integration-images-pull: rule")
	}
	body := strings.Join(recipe, "\n")
	for _, want := range []string{
		"INTEGRATION_IMAGE_NAMES='$(INTEGRATION_IMAGE_NAMES)'",
		"INTEGRATION_PULL_IMAGES='$(IT_PULL_IMAGES)'",
		"$(filter go-xkms-dev,$(IT_PULL_IMAGES))",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("integration-images-pull recipe does not carry %q", want)
		}
	}
	script, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "ci-registry.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"INTEGRATION_IMAGE_NAMES does not name",
		"which the integration-images job did not hand over",
		"not started by this shard's suites; not pulled",
	} {
		if !strings.Contains(string(script), want) {
			t.Errorf("scripts/ci-registry.sh handoff use does not carry %q", want)
		}
	}
}

func TestSuitePullImageProblems_CanFail(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "test", "a"), 0o755); err != nil {
		t.Fatal(err)
	}
	compose := "services:\n  s:\n    image: go-xkms-one:${XKMS_IMAGE_TAG:-latest}\n  t:\n    image: go-xkms-two:${XKMS_IMAGE_TAG:-latest}\n  u:\n    image: other:1\n"
	if err := os.WriteFile(filepath.Join(root, "test", "a", "docker-compose.yml"), []byte(compose), 0o644); err != nil {
		t.Fatal(err)
	}
	ci := []byte("jobs:\n  integration:\n    strategy:\n      matrix:\n        include:\n          - shard: 1\n            suites: integration-test-a\n")
	const names = "INTEGRATION_IMAGE_NAMES := go-xkms-one go-xkms-two\n"
	const rule = "integration-test-a: setup\n\t$(call run_a)\nsetup:\n\t@$(MAKE) --no-print-directory deep\ndeep:\n\ttrue\n"
	const macro = "define run_a\n\tcd test/a && $(call compose,a) run --rm s\nendef\n"
	good := names + "IT_IMAGES.integration-test-a := go-xkms-one go-xkms-two\n" + macro + rule
	if p := suitePullImageProblems(root, good, ci); len(p) != 0 {
		t.Fatalf("good Makefile reports %q", p)
	}
	for name, tc := range map[string]struct{ mk, want string }{
		"undeclared":         {names + macro + rule, "no IT_IMAGES.integration-test-a"},
		"missing image":      {names + "IT_IMAGES.integration-test-a := go-xkms-one\n" + macro + rule, "starts go-xkms-two"},
		"unknown image":      {names + "IT_IMAGES.integration-test-a := go-xkms-one go-xkms-two go-xkms-three\n" + macro + rule, "go-xkms-three, which INTEGRATION_IMAGE_NAMES does not"},
		"no names":           {"IT_IMAGES.integration-test-a := go-xkms-one\n" + macro + rule, "no INTEGRATION_IMAGE_NAMES"},
		"missing -f file":    {good + "deep2:\n\tdocker compose -f test/b/compose.yml up\n", ""},
		"through a sub-make": {names + "IT_IMAGES.integration-test-a := go-xkms-two\n" + "integration-test-a:\n\t@$(MAKE) --no-print-directory inner\ninner:\n\tcd test/a && docker compose up -d\n", "starts go-xkms-one"},
		"through a -f flag":  {names + "IT_IMAGES.integration-test-a := go-xkms-one\nA_COMPOSE := docker compose -f $(CURDIR)/test/a/docker-compose.yml\nintegration-test-a:\n\t$(A_COMPOSE) run --rm s\n", "starts go-xkms-two"},
		"absent compose dir": {names + "IT_IMAGES.integration-test-a := go-xkms-one\nintegration-test-a:\n\tcd test/none && docker compose up\n", "no compose file in test/none"},
	} {
		got := suitePullImageProblems(root, tc.mk, ci)
		if tc.want == "" {
			// A rule the suite does not reach is not read.
			if len(got) != 0 {
				t.Errorf("%s: reports %q", name, got)
			}
			continue
		}
		if !slices.ContainsFunc(got, func(p string) bool { return strings.Contains(p, tc.want) }) {
			t.Errorf("%s: got %q, want a problem containing %q", name, got, tc.want)
		}
	}
}
