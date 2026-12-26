package buildgates

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Issue #2309 (DS-9612): without -trimpath cmd/go hashes the package
// directory into each action ID, so every lane and verify clone builds new
// cache keys and the shared Go build cache grows without reuse.

// globalGOFLAGS matches an unconditional (not target-specific) export of
// GOFLAGS at the start of a Makefile line.
var globalGOFLAGS = regexp.MustCompile(`(?m)^export GOFLAGS\s*(?::=|\+=|=|\?=)(.*)$`)

// firstRule matches the first Makefile rule line (target: prerequisites).
var firstRule = regexp.MustCompile(`(?m)^[A-Za-z0-9_.%/-]+\s*:(?:[^=:\n]|$)`)

func TestMakefileExportsTrimpath(t *testing.T) {
	mk := readMakefile(t)
	m := globalGOFLAGS.FindStringSubmatchIndex(mk)
	if m == nil {
		t.Fatal("Makefile has no global `export GOFLAGS` line; every go build/test target needs -trimpath (#2309)")
	}
	if !strings.Contains(mk[m[2]:m[3]], "-trimpath") {
		t.Fatalf("Makefile global GOFLAGS export lacks -trimpath: %q", mk[m[0]:m[1]])
	}
	if r := firstRule.FindStringIndex(mk); r != nil && r[0] < m[0] {
		t.Fatalf("global GOFLAGS export must precede the first rule (found rule %q first)",
			strings.SplitN(mk[r[0]:], "\n", 2)[0])
	}
}

func TestMakefileCoverageKeepsGOFLAGS(t *testing.T) {
	mk := readMakefile(t)
	re := regexp.MustCompile(`(?m)^coverage:\s*export GOFLAGS\s*:=(.*)$`)
	m := re.FindStringSubmatch(mk)
	if m == nil {
		t.Fatal("coverage target-specific GOFLAGS line not found")
	}
	if !strings.Contains(m[1], "$(GOFLAGS)") && !strings.Contains(m[1], "-trimpath") {
		t.Fatalf("coverage GOFLAGS drops the global -trimpath: %q", m[0])
	}
}

// stripTrimpath is the shell command by which a recipe takes -trimpath out of
// the GOFLAGS the Makefile exports.
const stripTrimpath = `export GOFLAGS="$(filter-out -trimpath,$(GOFLAGS))"`

// golangci-lint's cgocall analysis re-reads cgo files by the paths the build
// records; under -trimpath they are module-relative and it stops with "can't
// parse raw cgo file". The lint recipe must export GOFLAGS without -trimpath
// before scripts/run-passes.sh starts the golangci-lint passes, which inherit
// it (builds and tests keep it).
func TestLintRecipeStripsTrimpath(t *testing.T) {
	mk := readMakefile(t)
	body := mustMakeRecipe(t, mk, "lint")
	const passes = "scripts/run-passes.sh $(LINT_JOBS) $(LINT_PASSES)"
	run := strings.Index(body, passes)
	if run < 0 {
		t.Fatalf("lint recipe has no `%s`", passes)
	}
	strip := strings.Index(body, stripTrimpath)
	if strip < 0 || strip > run {
		t.Fatal(`lint recipe must export GOFLAGS="$(filter-out -trimpath,$(GOFLAGS))" before golangci-lint runs (#2309)`)
	}
}

// go vet re-reads cgo files as golangci-lint does (#4038): under -trimpath it
// takes the cgo output another clone cached and opens that clone's source.
// make runs each logical recipe line in a shell of its own, so every line that
// vets must strip the flag before its first run. vet's `go vet` commands are
// VET_PASSES, which scripts/run-passes.sh runs with the recipe's environment.
func TestVetRecipesStripTrimpath(t *testing.T) {
	mk := readMakefile(t)
	for target, run := range map[string]string{
		"vet":             "scripts/run-passes.sh $(VET_JOBS) $(VET_PASSES)",
		"vet-integration": "scripts/vet-integration.sh",
	} {
		runs := 0
		for _, line := range strings.Split(mustMakeRecipe(t, mk, target), "\n") {
			at := strings.Index(line, run)
			if at < 0 || strings.HasPrefix(line, "@#") {
				continue
			}
			runs++
			if strip := strings.Index(line, stripTrimpath); strip < 0 || strip > at {
				t.Errorf("%s recipe must run `%s` before %q in the same shell (#4038): %s", target, stripTrimpath, run, line)
			}
		}
		if runs == 0 {
			t.Errorf("%s recipe has no %q", target, run)
		}
	}
}

// makeLogical returns the Makefile's logical lines: each backslash-continued
// line joined to the next.
func makeLogical(mk string) []string {
	var out []string
	cur := ""
	for _, line := range strings.Split(mk, "\n") {
		if strings.HasSuffix(line, "\\") {
			cur += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		out = append(out, cur+line)
		cur = ""
	}
	return out
}

// TestDevcontainerHelpersForwardGOFLAGS pins Codex P2 on #2322 (Makefile:21):
// the global export does not reach commands run through `docker compose
// exec`, so run_in_devcontainer and run_with_server (integration-test-fido2,
// integration-test-pkcs11-module, ...) must forward the exported GOFLAGS into
// every exec and append them to the devcontainer's own (-mod=readonly).
func TestDevcontainerHelpersForwardGOFLAGS(t *testing.T) {
	lines := makeLogical(readMakefile(t))
	const forward = `-e XKMS_CALLER_GOFLAGS="$$GOFLAGS"`
	merge := ""
	for _, l := range lines {
		if regexp.MustCompile(`^devcontainer_goflags\s*:?=`).MatchString(l) {
			merge = l
		}
	}
	if !strings.Contains(merge, `export GOFLAGS=`) || !strings.Contains(merge, `XKMS_CALLER_GOFLAGS`) {
		t.Errorf("devcontainer_goflags does not append XKMS_CALLER_GOFLAGS to the devcontainer's GOFLAGS: %q", merge)
	}
	for _, name := range []string{"run_in_devcontainer", "run_with_server"} {
		in, execs := false, 0
		for _, l := range lines {
			if l == "define "+name {
				in = true
				continue
			}
			if !in {
				continue
			}
			if l == "endef" {
				break
			}
			parts := strings.Split(l, "$(DOCKER_COMPOSE) exec")
			for _, p := range parts[1:] {
				execs++
				dev := strings.Index(p, " devcontainer ")
				if dev < 0 || !strings.Contains(p[:dev], forward) {
					t.Errorf("%s: compose exec does not forward GOFLAGS (%s): %q", name, forward, p)
				}
				if !strings.Contains(p, "$(devcontainer_goflags)") {
					t.Errorf("%s: compose exec command does not apply $(devcontainer_goflags): %q", name, p)
				}
			}
		}
		if execs == 0 {
			t.Errorf("%s has no $(DOCKER_COMPOSE) exec", name)
		}
	}
}

// TestDevcontainerGOFLAGSKeepsTheCdChain runs $(devcontainer_goflags) as the
// compose exec helpers expand it: a failed `cd <repo>` must stop the command
// (Codex P1 on #2322: a trailing `;` ran it in another directory), and a
// successful one runs it with the caller's flags appended.
func TestDevcontainerGOFLAGSKeepsTheCdChain(t *testing.T) {
	dir := t.TempDir()
	mk := filepath.Join(dir, "probe.mk")
	// env -i: the command sees only the devcontainer's own GOFLAGS and the
	// forwarded XKMS_CALLER_GOFLAGS, as in a compose exec, never the
	// GOFLAGS the Makefile exports on the host side.
	probe := "devcontainer-goflags-probe:\n\t@env -i PATH=\"$$PATH\" $(PROBE_ENV) bash -c \"cd $(PROBE_DIR) && $(devcontainer_goflags) echo ran \\$$GOFLAGS\"\n"
	if err := os.WriteFile(mk, []byte(probe), 0o644); err != nil {
		t.Fatal(err)
	}
	const caller = "XKMS_CALLER_GOFLAGS='-trimpath -tags=probecaller'"
	run := func(cdTo, env string) (string, error) {
		cmd := exec.Command("make", "-s", "--no-print-directory", "-f", "Makefile", "-f", mk,
			"devcontainer-goflags-probe", "PROBE_DIR="+cdTo, "PROBE_ENV="+env) // #nosec G204 -- a fixed probe target and test paths
		cmd.Dir = repoRoot
		var stderr strings.Builder
		cmd.Stderr = &stderr // Makefile parse-time noise stays out of the compared value
		out, err := cmd.Output()
		if err != nil {
			err = fmt.Errorf("%w: %s", err, stderr.String())
		}
		return strings.TrimSpace(string(out)), err
	}
	out, err := run(filepath.Join(dir, "missing-repo"), "GOFLAGS=-mod=readonly "+caller)
	if err == nil || strings.Contains(out, "ran") {
		t.Errorf("a failed cd still ran the command (err %v): %q", err, out)
	}
	for _, tc := range []struct{ env, want string }{
		{"GOFLAGS=-mod=readonly " + caller, "ran -mod=readonly -trimpath -tags=probecaller"},
		{caller, "ran -trimpath -tags=probecaller"},
	} {
		out, err := run(dir, tc.env)
		if err != nil || out != tc.want {
			t.Errorf("env %s: got %q (err %v), want the devcontainer's GOFLAGS with the caller's appended: %q", tc.env, out, err, tc.want)
			continue
		}
		for _, flag := range strings.Fields(tc.want)[1:] {
			if n := strings.Count(" "+out+" ", " "+flag+" "); n != 1 {
				t.Errorf("env %s: flag %s appears %d times in %q, want once", tc.env, flag, n, out)
			}
		}
	}
}

// TestAPIComposeForwardsGOFLAGS: every service the Makefile runs through
// $(API_COMPOSE) run (the API integration suites, integration-test-api-ssh
// among them) builds and tests with the caller's GOFLAGS, -trimpath
// included, on top of the image's -buildvcs=false (Codex P1 on #2322).
func TestAPIComposeForwardsGOFLAGS(t *testing.T) {
	services := map[string]bool{}
	for _, m := range regexp.MustCompile(`\$\(API_COMPOSE\) run (?:--rm )?([a-z0-9-]+)`).FindAllStringSubmatch(readMakefile(t), -1) {
		services[m[1]] = true
	}
	if !services["integration-tests"] {
		t.Fatalf("no $(API_COMPOSE) run of integration-tests in the Makefile: %v", services)
	}
	data, err := os.ReadFile(filepath.Join(repoRoot, "test", "integration", "api", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var compose struct {
		Services map[string]struct {
			Environment []string `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &compose); err != nil {
		t.Fatalf("parse api compose: %v", err)
	}
	for svc := range services {
		goflags := ""
		for _, e := range compose.Services[svc].Environment {
			if v, ok := strings.CutPrefix(e, "GOFLAGS="); ok {
				goflags = v
			}
		}
		// Compose interpolates ${GOFLAGS:-} from the Makefile's exported GOFLAGS.
		got := strings.Fields(strings.ReplaceAll(goflags, "${GOFLAGS:-}", "-mod=readonly -trimpath"))
		for _, want := range []string{"-buildvcs=false", "-trimpath", "-mod=readonly"} {
			if !slices.Contains(got, want) {
				t.Errorf("service %s: GOFLAGS %q does not carry %s with the caller's flags forwarded", svc, goflags, want)
			}
		}
	}
}

// TestSuiteImageGOFLAGSTrimpath: the compose `test` services built from
// Dockerfile.suite run go test themselves, outside the Makefile's exported
// GOFLAGS, so the image sets -trimpath and no suite service replaces GOFLAGS
// with a value that drops it (Codex #2322).
func TestSuiteImageGOFLAGSTrimpath(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "test/integration/Dockerfile.suite"))
	if err != nil {
		t.Fatal(err)
	}
	env := regexp.MustCompile(`(?m)^ENV GOFLAGS=(.*)$`).FindAllStringSubmatch(string(data), -1)
	if len(env) != 1 || !slices.Contains(strings.Fields(strings.Trim(env[0][1], `"`)), "-trimpath") {
		t.Errorf("Dockerfile.suite: want one ENV GOFLAGS line carrying -trimpath, got %q", env)
	}
	users := 0
	setsGOFLAGS := regexp.MustCompile(`\bGOFLAGS\s*[=:]`)
	err = filepath.WalkDir(filepath.Join(repoRoot, "test/integration"), func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".yml") && !strings.HasSuffix(p, ".yaml") {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(b), "Dockerfile.suite") {
			return err
		}
		users++
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") || !setsGOFLAGS.MatchString(line) {
				continue
			}
			if !strings.Contains(line, "-trimpath") && !strings.Contains(line, "${GOFLAGS") {
				t.Errorf("%s:%d sets GOFLAGS without -trimpath or the caller's GOFLAGS: %q", p, i+1, line)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if users == 0 {
		t.Fatal("no compose file under test/integration builds Dockerfile.suite; the walk is stale")
	}
}
