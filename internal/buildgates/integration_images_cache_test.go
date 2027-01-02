package buildgates

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// #2690, Ruling 888 on the integration-images layer cache and handoff: no
// image and no cache layer leaves the host before check-run-images passed on
// the images, the cache holds the final images' layers alone, and only a push
// to main writes it, from a build that read no cache.

// pushRecipeLines returns the recipe lines of target in the Makefile text mk.
func pushRecipeLines(mk, target string) []string {
	var lines []string
	in := false
	for _, l := range strings.Split(mk, "\n") {
		switch {
		case strings.HasPrefix(l, target+":") && !strings.HasPrefix(l, target+": "):
			in = true
		case in && strings.HasPrefix(l, "\t"):
			lines = append(lines, l)
		case in:
			return lines
		}
	}
	return lines
}

// imagesPushOrderProblems checks the integration-images-push recipe: it
// builds, then checks, then publishes, then saves the cache, and it never
// pushes from the builder (no bake to a registry output).
func imagesPushOrderProblems(mk string) []string {
	recipe := strings.Join(pushRecipeLines(mk, "integration-images-push"), "\n")
	if recipe == "" {
		return []string{"Makefile: no integration-images-push recipe"}
	}
	var problems []string
	steps := []string{"integration-images >&2", "check-run-images", "handoff publish", "cache-save"}
	last, lastStep := -1, ""
	for _, s := range steps {
		i := strings.Index(recipe, s)
		if i < 0 {
			problems = append(problems, fmt.Sprintf("Makefile: integration-images-push runs no %q", s))
			continue
		}
		if i < last {
			problems = append(problems, fmt.Sprintf("Makefile: integration-images-push runs %q before %q (Ruling 888: check before any push)", s, lastStep))
		}
		last, lastStep = i, s
	}
	for _, bad := range []string{"handoff bake", "buildx bake", "type=registry", "BUILDX_BAKE_ENTITLEMENTS_FS"} {
		if strings.Contains(recipe, bad) {
			problems = append(problems, fmt.Sprintf("Makefile: integration-images-push pushes from the builder (%q) before the check", bad))
		}
	}
	if !strings.Contains(recipe, `"$(IT_CACHE_WRITE)"`) {
		problems = append(problems, "Makefile: integration-images-push saves the cache without IT_CACHE_WRITE")
	}
	// #3011: the integration-images job runs this target on a GitHub-hosted
	// runner too, so a push to main there writes the layer cache, and a run
	// that writes it checks its images here first on any runner.
	for _, l := range strings.Split(recipe, "\n") {
		if strings.Contains(l, "cache-save") && strings.Contains(l, "github-hosted") {
			problems = append(problems, "Makefile: integration-images-push never saves the layer cache on a GitHub-hosted runner (#3011)")
		}
		if strings.Contains(l, "check-run-images") && strings.Contains(l, "github-hosted") && !strings.Contains(l, `-n "$(IT_CACHE_WRITE)"`) {
			problems = append(problems, "Makefile: integration-images-push skips check-run-images on a GitHub-hosted run that writes the layer cache (Ruling 888)")
		}
	}
	return append(problems, imagesPushCheckGateProblems(mk)...)
}

// imagesPushCheckGateProblems lists each path through the
// integration-images-push recipe that reaches the handoff publish without
// check-run-images having passed first (Ruling 888, #3011 review). make runs
// a recipe's lines in order and stops at the first that fails, so the check
// holds on every path, hosted or self-hosted, cache write or not, only when it
// is a line of its own, before the one line that publishes, that runs on
// every run (no shell condition, no runner or cache test) and whose failure
// fails the target (no "-" prefix, no "||", no ";" after it).
func imagesPushCheckGateProblems(mk string) []string {
	lines := pushRecipeLines(mk, "integration-images-push")
	if len(lines) == 0 {
		return []string{"Makefile: no integration-images-push recipe"}
	}
	var problems []string
	check, publish, publishes := -1, -1, 0
	for i, l := range lines {
		if strings.Contains(l, "handoff publish") {
			publishes++
			if publish < 0 {
				publish = i
			}
		}
		if !strings.Contains(l, "check-run-images") {
			continue
		}
		cmd := strings.TrimLeft(strings.TrimPrefix(l, "\t"), "@+")
		var why []string
		if strings.HasPrefix(cmd, "-") {
			why = append(why, "its failure is ignored (\"-\" prefix)")
		}
		if !strings.HasPrefix(strings.TrimLeft(cmd, "-@+"), "$(MAKE)") {
			why = append(why, "it is not a plain $(MAKE) call")
		}
		for _, bad := range []string{"if ", "||", "&&", ";", "RUNNER_ENVIRONMENT", "runner.environment", "github-hosted", "self-hosted", "IT_CACHE_WRITE"} {
			if strings.Contains(cmd, bad) {
				why = append(why, fmt.Sprintf("it carries %q", bad))
			}
		}
		if len(why) != 0 {
			problems = append(problems, "Makefile: integration-images-push runs check-run-images on some paths only, or lets a finding pass: "+strings.Join(why, ", ")+" (Ruling 888: every run checks before the handoff publish)")
			continue
		}
		if check < 0 {
			check = i
		}
	}
	switch {
	case publish < 0:
		problems = append(problems, "Makefile: integration-images-push has no handoff publish line")
	case check < 0:
		problems = append(problems, "Makefile: integration-images-push reaches the handoff publish with no unconditional check-run-images line (Ruling 888)")
	case check > publish:
		problems = append(problems, "Makefile: integration-images-push reaches the handoff publish before its unconditional check-run-images line (Ruling 888)")
	}
	if publishes > 1 {
		problems = append(problems, fmt.Sprintf("Makefile: integration-images-push publishes to the handoff repository on %d lines; one publish, after the check, is the only path", publishes))
	}
	return problems
}

func TestIntegrationImagesPushChecksBeforeAnyPush(t *testing.T) {
	mk, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if p := imagesPushOrderProblems(string(mk)); len(p) != 0 {
		t.Fatalf("%q", p)
	}
	sh, err := os.ReadFile(filepath.Join(repoRoot, "scripts", "ci-registry.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"handoff_bake", "BUILDX_BAKE_ENTITLEMENTS_FS", "output=type=registry"} {
		if bytes.Contains(sh, []byte(bad)) {
			t.Errorf("scripts/ci-registry.sh: %q pushes images from the builder before check-run-images", bad)
		}
	}
}

func TestIntegrationImagesPushOrder_CatchEachMismatch(t *testing.T) {
	good := "integration-images-push:\n" +
		"\t@$(MAKE) integration-images >&2\n" +
		"\t@$(MAKE) check-run-images >&2\n" +
		"\t@scripts/ci-registry.sh handoff publish $$images && if [ -n \"$(IT_CACHE_WRITE)\" ]; then scripts/ci-registry.sh cache-save $$images; fi\n" +
		"\nnext:\n"
	if p := imagesPushOrderProblems(good); len(p) != 0 {
		t.Fatalf("good recipe: %q", p)
	}
	// #3011 review: every path reaches the handoff publish through the
	// check, so a hosted run that writes no cache (every pull_request and
	// merge_group run) checks here too, before its images leave the job.
	check := "\t@$(MAKE) check-run-images >&2\n"
	guarded := func(line string) string { return strings.Replace(good, check, line, 1) }
	for name, mk := range map[string]string{
		"publish before check": "integration-images-push:\n" +
			"\t@$(MAKE) integration-images >&2\n" +
			"\t@scripts/ci-registry.sh handoff publish $$images\n" +
			"\t@$(MAKE) check-run-images >&2\n" +
			"\t@if [ -n \"$(IT_CACHE_WRITE)\" ]; then scripts/ci-registry.sh cache-save $$images; fi\n",
		"no check":                                 strings.Replace(good, "check-run-images", "true", 1),
		"bake to a registry":                       strings.Replace(good, "integration-images >&2", "integration-images >&2 && scripts/ci-registry.sh handoff bake", 1),
		"cache on every run":                       strings.Replace(good, `if [ -n "$(IT_CACHE_WRITE)" ]; then `, "if true; then ", 1),
		"no cache on a hosted runner":              strings.Replace(good, `if [ -n "$(IT_CACHE_WRITE)" ]; then `, `if [ -n "$(IT_CACHE_WRITE)" ] && [ "$${RUNNER_ENVIRONMENT:-}" != github-hosted ]; then `, 1),
		"hosted cache write unchecked":             strings.Replace(good, "\t@$(MAKE) check-run-images >&2\n", "\t@if [ \"$${RUNNER_ENVIRONMENT:-}\" != github-hosted ]; then $(MAKE) check-run-images >&2; fi\n", 1),
		"hosted run without cache write unchecked": guarded("\t@if [ \"$${RUNNER_ENVIRONMENT:-}\" != github-hosted ] || [ -n \"$(IT_CACHE_WRITE)\" ]; then $(MAKE) check-run-images >&2; fi\n"),
		"checked on a cache write alone":           guarded("\t@if [ -n \"$(IT_CACHE_WRITE)\" ]; then $(MAKE) check-run-images >&2; fi\n"),
		"checked on self-hosted alone":             guarded("\t@[ \"$${RUNNER_ENVIRONMENT:-}\" = github-hosted ] || $(MAKE) check-run-images >&2\n"),
		"finding ignored by prefix":                guarded("\t-@$(MAKE) check-run-images >&2\n"),
		"finding ignored by or":                    guarded("\t@$(MAKE) check-run-images >&2 || true\n"),
		"finding ignored by semicolon":             guarded("\t@$(MAKE) check-run-images >&2; true\n"),
		"second publish before the check":          guarded("\t@scripts/ci-registry.sh handoff publish $$images\n" + check),
		"no recipe":                                "other:\n\ttrue\n",
	} {
		if p := imagesPushOrderProblems(mk); len(p) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
}

// publishRequiredSetProblems checks that each command of text that runs the
// handoff publish gives it the images the run must hand over (#4828): without
// them an image the daemon lost is left out and nothing says so. A count of
// the listing cannot tell, since the listing lacks that image too.
func publishRequiredSetProblems(where, text, required string) []string {
	var problems []string
	publishes := 0
	for _, l := range strings.Split(uncommented(text), "\n") {
		before, _, found := strings.Cut(l, "scripts/ci-registry.sh handoff publish")
		if !found {
			continue
		}
		publishes++
		if !strings.HasSuffix(before, "INTEGRATION_IMAGE_NAMES="+required+" ") {
			problems = append(problems, fmt.Sprintf("%s: handoff publish is not given INTEGRATION_IMAGE_NAMES=%s", where, required))
		}
	}
	if publishes == 0 {
		problems = append(problems, where+": no handoff publish")
	}
	return problems
}

// TestIntegrationImageHandoverNamesTheRequiredSet: both hand-overs, on the
// job's builder and without one, give the publish the Makefile's one list.
func TestIntegrationImageHandoverNamesTheRequiredSet(t *testing.T) {
	const (
		makeSet = "'$(INTEGRATION_IMAGE_NAMES)'"
		ciSet   = `"$required"`
		ciList  = "required=$(make -s integration-images-list IT_LIST_REQUIRED=1)"
	)
	mk := readMakefile(t)
	recipe := strings.Join(pushRecipeLines(mk, "integration-images-push"), "\n")
	for _, p := range publishRequiredSetProblems("Makefile", recipe, makeSet) {
		t.Error(p)
	}
	ci := readCacheFile(t, ".github/workflows/ci.yml")
	for _, p := range publishRequiredSetProblems("ci.yml", ci, ciSet) {
		t.Error(p)
	}
	if !strings.Contains(ci, ciList) {
		t.Errorf("ci.yml: the hand-over without a builder does not run %s", ciList)
	}
	list := strings.Join(pushRecipeLines(mk, "integration-images-list"), "\n")
	if !strings.Contains(list, "$(if $(IT_LIST_REQUIRED),echo $(INTEGRATION_IMAGE_NAMES),") {
		t.Errorf("Makefile: integration-images-list IT_LIST_REQUIRED=1 does not print INTEGRATION_IMAGE_NAMES: %s", list)
	}

	for name, bad := range map[string]string{
		"no required set": "\tscripts/ci-registry.sh handoff publish $$images\n",
		"another set":     "\tINTEGRATION_IMAGE_NAMES=\"$$images\" scripts/ci-registry.sh handoff publish $$images\n",
		"no publish":      "\ttrue\n",
	} {
		if len(publishRequiredSetProblems("x", bad, makeSet)) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
}

// TestIntegrationImageCacheFiles: the write side embeds the cache inline (the
// final image's layers, pushed with the checked images) and reads no cache;
// no cache file exports to a registry or exports every stage (mode=max).
func TestIntegrationImageCacheFiles(t *testing.T) {
	dir := filepath.Join(repoRoot, "test", "integration", "cache")
	files, err := filepath.Glob(filepath.Join(dir, "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no cache files in %s: %v", dir, err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		body := uncommented(string(b))
		name := filepath.Base(f)
		if strings.Contains(body, "mode=max") {
			t.Errorf("%s: mode=max exports builder stages no check reads (Ruling 888)", name)
		}
		if strings.HasSuffix(name, ".cache-to.yml") {
			if strings.Contains(body, "cache_from") {
				t.Errorf("%s: the main build reads a cache a branch's run could have written", name)
			}
			if strings.Contains(body, "type=registry") || !strings.Contains(body, "type=inline") {
				t.Errorf("%s: the cache must be inline, pushed with the checked images, never exported by the build", name)
			}
		}
	}
}

func uncommented(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(l), "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}

// TestIntegrationImagesCacheFlags: make integration-images reads the cache on
// every CI run but a push to main, which reads none and embeds it inline;
// with no cache repository or no builder it adds no cache file.
func TestIntegrationImagesCacheFlags(t *testing.T) {
	dry := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("make", append([]string{"-n", "--no-print-directory", "-C", repoRoot, "integration-images", "IT_PROJECT=it-cache-test", "IT_IMAGE=it-cache-test"}, args...)...) // #nosec G204 -- a fixed target and fixed values
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("make -n integration-images %q: %v\n%s", args, err, out)
		}
		return string(out)
	}
	read := dry("IMAGES_BUILDER=b", "IT_CACHE_REPO=r")
	for _, f := range []string{"devcontainer", "suite", "challenges", "bootstrap", "api"} {
		if !strings.Contains(read, f+".cache-from.yml") {
			t.Errorf("a non-main run does not read the %s cache", f)
		}
	}
	if strings.Contains(read, ".cache-to.yml") {
		t.Error("a non-main run loads a cache-to file")
	}
	write := dry("IMAGES_BUILDER=b", "IT_CACHE_REPO=r", "IT_CACHE_WRITE=1")
	if strings.Contains(write, ".cache-from.yml") {
		t.Error("a push to main builds from the cache (a branch's run can write it)")
	}
	for _, f := range []string{"devcontainer", "suite"} {
		if !strings.Contains(write, f+".cache-to.yml") {
			t.Errorf("a push to main does not embed the %s cache", f)
		}
	}
	for _, args := range [][]string{{"IT_CACHE_REPO=r"}, {"IMAGES_BUILDER=b"}} {
		if out := dry(args...); strings.Contains(out, "test/integration/cache/") {
			t.Errorf("%q adds a cache file", args)
		}
	}
}

// TestCacheSaveRefusesAnyRunButAPushToMain: the script refuses the cache
// write itself, before any login or push, unless the run is a push to main.
func TestCacheSaveRefusesAnyRunButAPushToMain(t *testing.T) {
	for _, ev := range [][2]string{
		{"pull_request", "refs/pull/1/merge"},
		{"merge_group", "refs/heads/gh-readonly-queue/main/pr-1"},
		{"push", "refs/heads/feature"},
		{"", ""},
	} {
		cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts", "ci-registry.sh"), "cache-save", "go-xkms-server:x") // #nosec G204 -- a fixed script and fixed arguments
		cmd.Env = append(os.Environ(), "GITHUB_EVENT_NAME="+ev[0], "GITHUB_REF="+ev[1], "DOCKER_CONFIG="+t.TempDir(), "PATH=/nonexistent-docker:"+os.Getenv("PATH"))
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("%s %s: cache-save succeeded", ev[0], ev[1])
			continue
		}
		if !strings.Contains(string(out), "only a push to main writes the layer cache") {
			t.Errorf("%s %s: cache-save failed for another reason: %s", ev[0], ev[1], out)
		}
	}
}
