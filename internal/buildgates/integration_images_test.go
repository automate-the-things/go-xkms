package buildgates

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Issue #2266: every PKCS#11 sub-suite of `make integration-test` started the
// compose xkms-server with `up -d --build`, which rebuilt the softhsm, swtpm
// and xkms-server images each time (7-14 min per sub-suite on a loaded
// runner). integration-test now builds the three images once, through the
// integration-images target, and its suites start the prebuilt per-run tags.

// xkmsServerUpBuildVar is the one variable compose_up_xkms_server passes the
// compose build flag through.
const xkmsServerUpBuildVar = "XKMS_SERVER_UP_BUILD"

// makeRuleRecipe returns the prerequisites and the recipe lines of target's
// rule (not a target-specific variable assignment).
func makeRuleRecipe(makefile, target string) (prereqs, recipe []string, ok bool) {
	lines := strings.Split(strings.ReplaceAll(makefile, "\\\n", " "), "\n")
	head := regexp.MustCompile(`^` + regexp.QuoteMeta(target) + `[ \t]*:([^=;]*(?:;.*)?)$`)
	for i, line := range lines {
		m := head.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		list, inline := cutRecipe(m[1])
		prereqs = strings.Fields(strings.ReplaceAll(list, "|", " "))
		if inline = strings.TrimSpace(inline); inline != "" {
			recipe = append(recipe, inline)
		}
		for _, r := range lines[i+1:] {
			if !strings.HasPrefix(r, "\t") {
				break
			}
			recipe = append(recipe, strings.TrimSpace(r))
		}
		return prereqs, recipe, true
	}
	return nil, nil, false
}

// makeDefine returns the body of `define name ... endef`.
func makeDefine(makefile, name string) (string, bool) {
	m := regexp.MustCompile(`(?ms)^define ` + regexp.QuoteMeta(name) + `\n(.*?)^endef`).
		FindStringSubmatch(makefile)
	if m == nil {
		return "", false
	}
	return m[1], true
}

// composeUpXkmsServerProblems lists why a compose_up_xkms_server body would
// rebuild the images on every suite: a literal `up -d --build`, or an `up`
// of xkms-server that does not take its build flag from XKMS_SERVER_UP_BUILD.
func composeUpXkmsServerProblems(body string) []string {
	var problems []string
	if strings.Contains(body, "up -d --build") {
		problems = append(problems, "compose_up_xkms_server runs a literal `up -d --build`")
	}
	ups := regexp.MustCompile(`\$\(DOCKER_COMPOSE\) up [^;|]*xkms-server`).FindAllString(body, -1)
	if len(ups) == 0 {
		problems = append(problems, "compose_up_xkms_server starts no xkms-server with $(DOCKER_COMPOSE) up")
	}
	want := "$(DOCKER_COMPOSE) up -d $(" + xkmsServerUpBuildVar + ") xkms-server"
	for _, up := range ups {
		if up != want {
			problems = append(problems, "compose_up_xkms_server runs "+up+", want "+want)
		}
	}
	return problems
}

func TestIntegrationImagesTargetBuildsTheThreeImagesOnce(t *testing.T) {
	makefile := readMakefile(t)
	if !regexp.MustCompile(`(?m)^\.PHONY:.*\bintegration-images\b`).MatchString(makefile) {
		t.Error("integration-images must be a .PHONY target")
	}
	_, recipe, ok := makeRuleRecipe(makefile, "integration-images")
	if !ok {
		t.Fatal("Makefile has no integration-images: rule")
	}
	// softhsm and swtpm are named by their content: the build names them
	// through $(INTEGRATION_CONTENT_BUILD), which drops one only when
	// INTEGRATION_CONTENT_REFS hands it over (pulled, not built), so each
	// image is still built at most once.
	contentServices := map[string]bool{}
	if m := regexp.MustCompile(`(?m)^INTEGRATION_CONTENT_SERVICES[ \t]*:?=(.*)$`).FindStringSubmatch(makefile); m != nil {
		for _, pair := range strings.Fields(m[1]) {
			if _, svc, ok := strings.Cut(pair, "="); ok {
				contentServices[svc] = true
			}
		}
	}
	builds := 0
	for _, line := range recipe {
		rest, found := strings.CutPrefix(line, "$(DOCKER_COMPOSE) build ")
		if !found {
			continue
		}
		builds++
		fields := strings.Fields(rest)
		viaContent := slices.Contains(fields, "$(INTEGRATION_CONTENT_BUILD)")
		for _, svc := range []string{"softhsm", "swtpm", "xkms-server"} {
			if slices.Contains(fields, svc) {
				continue
			}
			if viaContent && contentServices[svc] && svc != "xkms-server" {
				continue
			}
			t.Errorf("integration-images build %q does not name %s", line, svc)
		}
	}
	if builds != 1 {
		t.Errorf("integration-images must run one $(DOCKER_COMPOSE) build of softhsm, "+
			"swtpm and xkms-server; recipe is %q", recipe)
	}
}

// The handoff tags the canonical server image for these services. Compare
// their full build definitions (including secret sources) so a new build
// argument, target, context, or secret cannot silently be omitted in CI.
func TestIntegrationServerAliasesHaveIdenticalBuilds(t *testing.T) {
	type service struct {
		Image string         `yaml:"image"`
		Build map[string]any `yaml:"build"`
	}
	type compose struct {
		Services map[string]service        `yaml:"services"`
		Secrets  map[string]map[string]any `yaml:"secrets"`
	}
	load := func(path string) compose {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(repoRoot, path))
		if err != nil {
			t.Fatal(err)
		}
		var config compose
		if err := yaml.Unmarshal(data, &config); err != nil {
			t.Fatal(err)
		}
		return config
	}
	build := func(path, name string) (string, map[string]any) {
		t.Helper()
		config := load(path)
		svc := config.Services[name]
		context, ok := svc.Build["context"].(string)
		if !ok {
			t.Fatalf("%s: %s has no build context", path, name)
		}
		dir := filepath.Dir(path)
		svc.Build["context"] = filepath.Clean(filepath.Join(dir, context))
		secrets, ok := svc.Build["secrets"].([]any)
		if !ok {
			t.Fatalf("%s: %s has no build secrets", path, name)
		}
		sources := make(map[string]map[string]any)
		for _, secret := range secrets {
			key, ok := secret.(string)
			if !ok || config.Secrets[key] == nil {
				t.Fatalf("%s: %s has an unknown build secret %v", path, name, secret)
			}
			source := config.Secrets[key]
			if file, ok := source["file"].(string); ok {
				source["file"] = filepath.Clean(filepath.Join(dir, file))
			}
			sources[key] = source
		}
		svc.Build["secrets"] = sources
		image, _, _ := strings.Cut(svc.Image, ":")
		return image, svc.Build
	}

	_, canonical := build("build/docker/devcontainer/compose.yaml", "xkms-server")
	if overlay := load("build/docker/devcontainer/compose.ci.yaml"); overlay.Services["xkms-server"].Build != nil {
		t.Fatal("CI overlay changes the canonical server build")
	}
	services := map[string][]string{
		"test/integration/challenges/docker-compose.yml": {"acme-server", "test"},
		"test/integration/bootstrap/docker-compose.yml":  {"xkms-server", "zone-generator"},
		"test/integration/api/docker-compose.yml":        {"xkms-server", "integration-tests"},
	}
	var aliases []string
	for path, names := range services {
		for _, name := range names {
			image, definition := build(path, name)
			if !reflect.DeepEqual(canonical, definition) {
				t.Errorf("%s: %s build differs from the canonical server image", path, name)
			}
			aliases = append(aliases, image)
		}
	}
	makefile := readMakefile(t)
	for _, assignment := range []string{
		"integration-images-push: export INTEGRATION_SHARE_SERVER_IMAGE := 1",
		"integration-images-push: export INTEGRATION_SERVER_ALIASES := $(INTEGRATION_SERVER_ALIASES)",
	} {
		if !strings.Contains(makefile, assignment) {
			t.Errorf("handoff does not enable image sharing: missing %s", assignment)
		}
	}
	m := regexp.MustCompile(`(?m)^INTEGRATION_SERVER_ALIASES := (.*)$`).FindStringSubmatch(makefile)
	if m == nil {
		t.Fatal("Makefile has no INTEGRATION_SERVER_ALIASES")
	}
	got := strings.Fields(m[1])
	slices.Sort(got)
	slices.Sort(aliases)
	if !slices.Equal(got, aliases) {
		t.Errorf("server aliases = %v, want %v", got, aliases)
	}
}

func TestIntegrationTestBuildsImagesBeforeTheFirstSuite(t *testing.T) {
	prereqs, _, ok := makeRuleRecipe(readMakefile(t), "integration-test")
	if !ok {
		t.Fatal("Makefile has no integration-test: rule")
	}
	if len(prereqs) < 3 || prereqs[0] != "clean-test-containers" ||
		prereqs[1] != "integration-images" ||
		!strings.HasPrefix(prereqs[2], "integration-test-") {
		t.Errorf("integration-test must run clean-test-containers, then "+
			"integration-images, then its suites; prerequisites are %q", prereqs)
	}
}

func TestComposeUpXkmsServerTakesBuildFlagFromVariable(t *testing.T) {
	makefile := readMakefile(t)
	body, ok := makeDefine(makefile, "compose_up_xkms_server")
	if !ok {
		t.Fatal("Makefile has no compose_up_xkms_server define")
	}
	for _, p := range composeUpXkmsServerProblems(body) {
		t.Error(p)
	}
	if !regexp.MustCompile(`(?m)^` + xkmsServerUpBuildVar + `[ \t]*\?=[ \t]*--build[ \t]*$`).
		MatchString(makefile) {
		t.Errorf("Makefile must default %s ?= --build, so a sub-suite run on its "+
			"own still builds", xkmsServerUpBuildVar)
	}
	if !regexp.MustCompile(`(?m)^integration-test[ \t]*:[ \t]*` + xkmsServerUpBuildVar +
		`[ \t]*:=[ \t]*$`).MatchString(makefile) {
		t.Errorf("integration-test must set %s empty (integration-test: %s :=), so its "+
			"suites start the images integration-images built", xkmsServerUpBuildVar,
			xkmsServerUpBuildVar)
	}
}

// TestComposeUpXkmsServerProblemsCatchesRebuildEverySuite feeds the define as
// it was before #2266 and expects the gate to fail it.
func TestComposeUpXkmsServerProblemsCatchesRebuildEverySuite(t *testing.T) {
	before := `	@$(MAKE) --no-print-directory stage-gomodauth
	@case "$(XKMS_COMPOSE_SERVER)" in \
		1|yes|on) \
			$(DOCKER_COMPOSE) up -d --build xkms-server; \
			$(MAKE) --no-print-directory devcontainer-server-wait ;; \
		*) \
			if docker image inspect $(XKMS_SERVER_IMAGE) >/dev/null 2>&1; then \
				$(DOCKER_COMPOSE) up -d --build xkms-server || true; \
			fi ;; \
	esac
`
	if len(composeUpXkmsServerProblems(before)) == 0 {
		t.Fatal("the pre-#2266 define (up -d --build in every suite) must fail the gate")
	}
	after := strings.ReplaceAll(before, "up -d --build", "up -d $("+xkmsServerUpBuildVar+")")
	if p := composeUpXkmsServerProblems(after); len(p) != 0 {
		t.Fatalf("the fixed define must pass the gate, got %q", p)
	}
}
