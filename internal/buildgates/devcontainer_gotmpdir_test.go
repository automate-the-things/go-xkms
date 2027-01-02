package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// hostGotmpdirVar is the host path a self-hosted runner gives each job for
// Go's work directory (#3789). GitHub-hosted runners do not set it.
const hostGotmpdirVar = "RUNNER_HOST_GOTMPDIR"

const (
	gotmpdirRun     = "go-xkms-ci-7-1"
	gotmpdirHost    = "/runner/work/gotmp-7"
	gotmpdirBase    = "build/docker/devcontainer/compose.yaml"
	gotmpdirCI      = "build/docker/devcontainer/compose.ci.yaml"
	gotmpdirOverlay = "build/docker/devcontainer/compose.gotmpdir.yaml"
	gotmpdirInside  = "/tmp/gotmp"

	// Inside the devcontainer a run_in_devcontainer target starts nothing; a
	// run_with_server target starts xkms-server unless XKMS_COMPOSE_SERVER=0.
	devcontainerSkipTarget   = "devcontainer-module-env"
	devcontainerServerTarget = "integration-test-pkcs11-conformance"
)

// devcontainerUpTargets start a service of the devcontainer stack, one target
// for each recipe or macro that does; devcontainerOtherTargets use the same
// compose command and start nothing.
var (
	devcontainerUpTargets = []string{
		"devcontainer-up", "devcontainer-shell", "devcontainer-verify", "devcontainer-server-up",
		devcontainerSkipTarget, devcontainerServerTarget, "integration-test-logins-quicbaas",
	}
	devcontainerOtherTargets = []string{
		"devcontainer-clean", "devcontainer-down", "devcontainer-server-build", "integration-images", "integration-dev-image",
	}
)

// gotmpdirEnv is this process's environment without the variables that select
// the stack's compose files, plus set. Its docker is a fake that logs.
func gotmpdirEnv(t *testing.T, set ...string) (env []string, log string) {
	t.Helper()
	all, log := harnessFakeDocker(t)
	drop := []string{
		hostGotmpdirVar, "RUNNER_ENVIRONMENT", "GITHUB_RUN_ID", "COMPOSE_RUN_ID", "IT_PROJECT",
		"XKMS_IMAGE_TAG", "XKMS_DEVCONTAINER", "IT_CACHE_REPO", "IMAGES_BUILDER", "XKMS_COMPOSE_SERVER",
	}
	for _, kv := range all {
		if name, _, _ := strings.Cut(kv, "="); !slices.Contains(drop, name) {
			env = append(env, kv)
		}
	}
	return append(env, set...), log
}

var devcontainerComposeCmd = regexp.MustCompile(`docker compose -p \S+-devcontainer((?: -f [^\s"]+)*)`)

// TestDevcontainerComposeFiles: every compose command of the devcontainer
// stack names the same files, and the work directory's overlay is one of them
// only in a CI run whose runner gives the directory.
func TestDevcontainerComposeFiles(t *testing.T) {
	const run, host = "IT_PROJECT=" + gotmpdirRun, hostGotmpdirVar + "=" + gotmpdirHost
	local := " -f " + gotmpdirBase
	ci := local + " -f " + gotmpdirCI
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{"self-hosted with the variable", []string{run, "RUNNER_ENVIRONMENT=self-hosted", host}, ci + " -f " + gotmpdirOverlay},
		{"run id alone, with the variable", []string{"GITHUB_RUN_ID=7", "RUNNER_ENVIRONMENT=self-hosted", host}, ci + " -f " + gotmpdirOverlay},
		{"hosted without the variable", []string{run, "RUNNER_ENVIRONMENT=github-hosted"}, ci},
		{"hosted with the variable empty", []string{run, "RUNNER_ENVIRONMENT=github-hosted", hostGotmpdirVar + "="}, ci},
		{"local without the variable", nil, local},
		{"local with the variable", []string{host}, local},
		{"local on a self-hosted runner", []string{"RUNNER_ENVIRONMENT=self-hosted"}, local},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, _ := gotmpdirEnv(t, tc.env...)
			targets := slices.Concat(devcontainerUpTargets, devcontainerOtherTargets)
			out, err := runMakeReal(t, env, append([]string{"-n"}, targets...)...)
			if err != nil {
				t.Fatalf("make -n %s: %v\n%s", targets, err, out)
			}
			cmds := devcontainerComposeCmd.FindAllStringSubmatch(out, -1)
			if len(cmds) < len(targets) {
				t.Errorf("make -n %s names %d compose commands of the devcontainer stack, want one or more for each target", targets, len(cmds))
			}
			for _, m := range cmds {
				if m[1] != tc.want {
					t.Errorf("compose files%s, want%s", m[1], tc.want)
				}
			}
		})
	}
}

// TestDevcontainerStartNeedsHostGotmpdir: on a self-hosted runner that gives
// no work directory, each target that starts the stack fails and names the
// variable, and every other target still runs.
func TestDevcontainerStartNeedsHostGotmpdir(t *testing.T) {
	set := []string{"IT_PROJECT=" + gotmpdirRun, "RUNNER_ENVIRONMENT=self-hosted"}
	env, _ := gotmpdirEnv(t, set...)
	refused := func(env []string, target string) {
		t.Helper()
		out, err := runMakeReal(t, env, "-n", target)
		if err == nil || !strings.Contains(out, hostGotmpdirVar) {
			t.Errorf("make -n %s: err %v, want a failure that names %s:\n%s", target, err, hostGotmpdirVar, out)
		}
	}
	for _, target := range devcontainerUpTargets {
		refused(env, target)
	}
	inside := append(slices.Clone(env), "XKMS_DEVCONTAINER=1")
	for _, target := range devcontainerUpTargets {
		if target != devcontainerSkipTarget {
			refused(inside, target)
		}
	}
	for _, server := range []string{"", "auto", "1"} {
		refused(append(slices.Clone(inside), "XKMS_COMPOSE_SERVER="+server), devcontainerServerTarget)
	}
	empty, _ := gotmpdirEnv(t, append(set, hostGotmpdirVar+"=")...)
	refused(empty, "devcontainer-server-up")
	others := append([]string{"-n", "help"}, devcontainerOtherTargets...)
	if out, err := runMakeReal(t, env, others...); err != nil {
		t.Errorf("make %s: %v\n%s", others, err, out)
	}
}

// TestDevcontainerStartFailsBeforeUp runs the recipes: the refused start calls
// no docker, and devcontainer-clean still takes the stack down.
func TestDevcontainerStartFailsBeforeUp(t *testing.T) {
	env, log := gotmpdirEnv(t, "IT_PROJECT="+gotmpdirRun, "RUNNER_ENVIRONMENT=self-hosted")
	if out, err := runMakeReal(t, env, "devcontainer-server-up"); err == nil || !strings.Contains(out, hostGotmpdirVar) {
		t.Errorf("make devcontainer-server-up: err %v, want a failure that names %s:\n%s", err, hostGotmpdirVar, out)
	}
	if calls, err := os.ReadFile(log); err == nil && strings.Contains(string(calls), " up ") {
		t.Errorf("the refused start reached compose up:\n%s", calls)
	}
	if out, err := runMakeReal(t, env, "devcontainer-clean"); err != nil {
		t.Fatalf("make devcontainer-clean: %v\n%s", err, out)
	}
	calls, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(calls), " down -v ") {
		t.Errorf("devcontainer-clean took no stack down:\n%s", calls)
	}
}

// TestDevcontainerSuitesRunInsideWithoutHostGotmpdir runs the recipes that
// skip the start inside the devcontainer: they need no host directory there
// and issue no up. Outside, the same recipes do issue one.
func TestDevcontainerSuitesRunInsideWithoutHostGotmpdir(t *testing.T) {
	for _, tc := range []struct{ name, target, server string }{
		{"no server", devcontainerSkipTarget, "auto"},
		{"server 0", devcontainerServerTarget, "0"},
		{"server no", devcontainerServerTarget, "no"},
		{"server off", devcontainerServerTarget, "off"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run := func(set ...string) string {
				t.Helper()
				env, log := gotmpdirEnv(t, append(set, "IT_PROJECT="+gotmpdirRun, "RUNNER_ENVIRONMENT=self-hosted")...)
				// The scripts a suite runs through bash are not under test.
				if err := os.WriteFile(filepath.Join(filepath.Dir(log), "bash"), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
				out, err := runMakeReal(t, env, tc.target, "GO=true", "XKMS_COMPOSE_SERVER="+tc.server,
					"GOMODAUTH_FILE="+filepath.Join(t.TempDir(), "gomodauth.env"))
				if err != nil {
					t.Fatalf("make %s: %v\n%s", tc.target, err, out)
				}
				calls, err := os.ReadFile(log)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				return string(calls)
			}
			if calls := run("XKMS_DEVCONTAINER=1"); strings.Contains(calls, " up ") {
				t.Errorf("the run inside the devcontainer reached compose up:\n%s", calls)
			}
			if calls := run(hostGotmpdirVar + "=" + gotmpdirHost); !strings.Contains(calls, " up ") {
				t.Errorf("the run outside the devcontainer started no stack:\n%s", calls)
			}
		})
	}
}

var (
	makeBlockStart    = regexp.MustCompile(`^(?:define )?([A-Za-z0-9_-]+)(?::|$)`)
	devcontainerStart = regexp.MustCompile(`\$\(DOCKER_COMPOSE\)(?: --profile \S+)? up `)
	devcontainerIf    = regexp.MustCompile(`if \[ -([nz]) "\$\$XKMS_DEVCONTAINER" \]; then \\$`)
)

// unguardedStarts names each rule or define of a Makefile that starts the
// devcontainer stack without $(need_host_gotmpdir) before the first up.
// $(need_host_gotmpdir_outside) guards only an up in the branch the recipe
// takes outside the devcontainer.
func unguardedStarts(mk string) []string {
	var bad []string
	var block string
	var guarded, guardedOutside, inIf, outside bool
	for _, l := range strings.Split(mk, "\n") {
		if strings.HasPrefix(l, "#") {
			continue
		}
		if m := makeBlockStart.FindStringSubmatch(l); m != nil && l != "endef" {
			block, guarded, guardedOutside, inIf, outside = m[1], false, false, false, false
		}
		if strings.Contains(l, "$(need_host_gotmpdir)") {
			guarded = true
		}
		if strings.Contains(l, "$(need_host_gotmpdir_outside)") {
			guardedOutside = true
		}
		if m := devcontainerIf.FindStringSubmatch(l); m != nil {
			inIf, outside = true, m[1] == "z"
		} else if cmd := strings.TrimSpace(l); inIf && cmd == `else \` {
			outside = !outside
		} else if inIf && (cmd == "fi" || strings.HasPrefix(cmd, "fi;")) {
			inIf, outside = false, false
		}
		if devcontainerStart.MatchString(l) && !guarded && (!guardedOutside || !outside) && !slices.Contains(bad, block) {
			bad = append(bad, block)
		}
	}
	return bad
}

func TestEveryDevcontainerStartIsGuarded(t *testing.T) {
	mk := readMakefile(t)
	if !devcontainerStart.MatchString(mk) {
		t.Fatal("the Makefile starts no devcontainer stack")
	}
	for _, b := range unguardedStarts(mk) {
		t.Errorf("%s starts the devcontainer stack without $(need_host_gotmpdir)", b)
	}
}

func TestUnguardedStartsCatchesEachForm(t *testing.T) {
	const mk = "good:\n\t$(need_host_gotmpdir)\n\t$(DOCKER_COMPOSE) up -d a\n" +
		"rule: dep\n\t$(DOCKER_COMPOSE) up -d a\n\t$(DOCKER_COMPOSE) up -d b\n" +
		"define macro\n\t@$(DOCKER_COMPOSE) --profile p up -d a\nendef\n" +
		"clean:\n\t$(DOCKER_COMPOSE) down\n" +
		"skips:\n\t$(need_host_gotmpdir_outside)@if [ -n \"$$XKMS_DEVCONTAINER\" ]; then \\\n\t\ttrue; \\\n\telse \\\n\t\t$(DOCKER_COMPOSE) up -d a; \\\n\tfi\n" +
		"always:\n\t$(need_host_gotmpdir_outside)$(DOCKER_COMPOSE) up -d a\n" +
		"inside:\n\t$(need_host_gotmpdir_outside)@if [ -n \"$$XKMS_DEVCONTAINER\" ]; then \\\n\t\t$(DOCKER_COMPOSE) up -d a; \\\n\tfi\n" +
		"after:\n\t$(need_host_gotmpdir_outside)@if [ -z \"$$XKMS_DEVCONTAINER\" ]; then \\\n\t\ttrue; \\\n\tfi\n\t$(DOCKER_COMPOSE) up -d a\n"
	want := []string{"rule", "macro", "always", "inside", "after"}
	if got := unguardedStarts(mk); !slices.Equal(got, want) {
		t.Errorf("unguardedStarts = %q, want %q", got, want)
	}
}

// TestGotmpdirOverlay: the overlay gives the devcontainer service, and no
// other, the host directory at a short path, and never creates it on the host.
func TestGotmpdirOverlay(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, gotmpdirOverlay))
	if err != nil {
		t.Fatal(err)
	}
	type service struct {
		Volumes []struct {
			Type   string `yaml:"type"`
			Source string `yaml:"source"`
			Target string `yaml:"target"`
			Bind   struct {
				CreateHostPath *bool `yaml:"create_host_path"`
			} `yaml:"bind"`
		} `yaml:"volumes"`
		Environment []string `yaml:"environment"`
	}
	var overlay struct {
		Services map[string]service `yaml:"services"`
	}
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&overlay); err != nil {
		t.Fatalf("parse %s: %v", gotmpdirOverlay, err)
	}
	dev, ok := overlay.Services["devcontainer"]
	if !ok || len(overlay.Services) != 1 {
		t.Fatalf("%s must change the devcontainer service alone, got %d services", gotmpdirOverlay, len(overlay.Services))
	}
	if !slices.Equal(dev.Environment, []string{"GOTMPDIR=" + gotmpdirInside}) {
		t.Errorf("environment %q, want GOTMPDIR=%s alone", dev.Environment, gotmpdirInside)
	}
	if len(dev.Volumes) != 1 {
		t.Fatalf("%d volumes, want one", len(dev.Volumes))
	}
	v := dev.Volumes[0]
	if v.Type != "bind" || v.Target != gotmpdirInside || !strings.HasPrefix(v.Source, "${"+hostGotmpdirVar+":?") {
		t.Errorf("mount %+v, want a bind of ${%s:?...} at %s", v, hostGotmpdirVar, gotmpdirInside)
	}
	if v.Bind.CreateHostPath == nil || *v.Bind.CreateHostPath {
		t.Error("the bind must set create_host_path: false, so a wrong path fails")
	}
}
