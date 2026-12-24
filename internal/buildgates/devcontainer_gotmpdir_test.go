package buildgates

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const (
	gotmpdirBase    = "build/docker/devcontainer/compose.yaml"
	gotmpdirCI      = "build/docker/devcontainer/compose.ci.yaml"
	gotmpdirOverlay = "build/docker/devcontainer/compose.gotmpdir.yaml"
)

// gotmpdirMake runs a make target with the fake docker and only the runner
// variables extra names, and returns the compose files of each docker compose
// call it made.
func gotmpdirMake(t *testing.T, extra []string, target string, args ...string) (files [][]string, out string, err error) {
	t.Helper()
	base, log := harnessFakeDocker(t)
	var env []string
	for _, kv := range base {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "RUNNER_HOST_GOTMPDIR", "RUNNER_ENVIRONMENT", "GITHUB_RUN_ID", "COMPOSE_RUN_ID", "IT_PROJECT", "XKMS_DEVCONTAINER":
			continue
		}
		env = append(env, kv)
	}
	env = append(env, extra...)
	args = append([]string{target, "GOMODAUTH_FILE=" + filepath.Join(t.TempDir(), "gomodauth.env")}, args...)
	out, err = runMakeReal(t, env, args...)
	b, readErr := os.ReadFile(log)
	if readErr != nil && !os.IsNotExist(readErr) {
		t.Fatal(readErr)
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || f[0] != "compose" || f[1] != "-p" {
			continue
		}
		var call []string
		for i := 3; i+1 < len(f) && f[i] == "-f"; i += 2 {
			call = append(call, f[i+1])
		}
		files = append(files, call)
	}
	return files, out, err
}

// TestDevcontainerGotmpdirFiles holds that a target that starts the stack and
// the teardown both resolve to the compose files the job's environment calls
// for: the GOTMPDIR overlay when the runner names the host directory, and the
// files used before it existed on a hosted runner and in a local run.
func TestDevcontainerGotmpdirFiles(t *testing.T) {
	ciArgs := []string{"IT_PROJECT=" + harnessCleanupProject}
	for _, tc := range []struct {
		name string
		env  []string
		args []string
		want []string
	}{
		{"self-hosted with the variable", []string{"RUNNER_ENVIRONMENT=self-hosted", "RUNNER_HOST_GOTMPDIR=/host/job/gotmp"}, ciArgs, []string{gotmpdirBase, gotmpdirCI, gotmpdirOverlay}},
		{"hosted without the variable", []string{"RUNNER_ENVIRONMENT=github-hosted"}, ciArgs, []string{gotmpdirBase, gotmpdirCI}},
		{"hosted with an empty variable", []string{"RUNNER_ENVIRONMENT=github-hosted", "RUNNER_HOST_GOTMPDIR="}, ciArgs, []string{gotmpdirBase, gotmpdirCI}},
		{"local", nil, nil, []string{gotmpdirBase}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, target := range []string{"integration-test-webauthn-browser", "devcontainer-clean"} {
				files, out, err := gotmpdirMake(t, tc.env, target, tc.args...)
				if err != nil {
					t.Fatalf("make %s: %v\n%s", target, err, out)
				}
				if len(files) < 2 {
					t.Fatalf("make %s made %d docker compose calls, want at least 2\n%s", target, len(files), out)
				}
				for _, got := range files {
					if !reflect.DeepEqual(got, tc.want) {
						t.Errorf("make %s used the compose files %v, want %v", target, got, tc.want)
					}
				}
			}
		})
	}
}

// TestDevcontainerGotmpdirRefusal holds that on a self-hosted runner without
// the host directory a target that uses the stack fails, naming the variable,
// before any docker compose call. The teardown, which starts nothing, still
// runs, and so does a target that does not use the stack.
func TestDevcontainerGotmpdirRefusal(t *testing.T) {
	for name, extra := range map[string][]string{
		"unset": {"RUNNER_ENVIRONMENT=self-hosted"},
		"empty": {"RUNNER_ENVIRONMENT=self-hosted", "RUNNER_HOST_GOTMPDIR="},
	} {
		t.Run(name, func(t *testing.T) {
			project := "IT_PROJECT=" + harnessCleanupProject
			for _, target := range []string{"integration-test-webauthn-browser", "integration-test-pkcs11-module", "devcontainer-up"} {
				files, out, err := gotmpdirMake(t, extra, target, project)
				if err == nil {
					t.Errorf("make %s passed without RUNNER_HOST_GOTMPDIR:\n%s", target, out)
				}
				if !strings.Contains(out, "RUNNER_HOST_GOTMPDIR is unset or empty") {
					t.Errorf("make %s does not name the variable:\n%s", target, out)
				}
				if len(files) != 0 {
					t.Errorf("make %s called docker compose %d times before it failed", target, len(files))
				}
			}
			files, out, err := gotmpdirMake(t, extra, "devcontainer-clean", project)
			if err != nil || len(files) != 2 {
				t.Errorf("make devcontainer-clean made %d docker compose calls, want 2: %v\n%s", len(files), err, out)
			}
			if _, out, err := gotmpdirMake(t, extra, "integration-content-images", project); err != nil {
				t.Errorf("make integration-content-images, which uses no stack: %v\n%s", err, out)
			}
		})
	}
}

// TestDevcontainerGotmpdirOverlay holds what the overlay does: it binds the
// directory the runner names, and no path of its own, at /tmp/gotmp, makes
// that the devcontainer's GOTMPDIR, and changes nothing else.
func TestDevcontainerGotmpdirOverlay(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot, gotmpdirOverlay))
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]any
	if err := yaml.Unmarshal(b, &got); err != nil {
		t.Fatalf("parse %s: %v", gotmpdirOverlay, err)
	}
	want := map[string]any{"services": map[string]any{"devcontainer": map[string]any{
		"volumes": []any{map[string]any{
			"type":   "bind",
			"source": "${RUNNER_HOST_GOTMPDIR:?RUNNER_HOST_GOTMPDIR is unset; it is the host directory of the job's Go work directory}",
			"target": "/tmp/gotmp",
			"bind":   map[string]any{"create_host_path": false},
		}},
		"environment": []any{"GOTMPDIR=/tmp/gotmp"},
	}}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s is\n%v\nwant\n%v", gotmpdirOverlay, got, want)
	}
}
