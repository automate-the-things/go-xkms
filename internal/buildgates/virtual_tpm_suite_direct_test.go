package buildgates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// unprivilegedSuites are the integration suites that need no device, no
// privilege and no other service, by the name of their directory below
// test/integration, which their make target and compose file share. Each value
// is a flag the suite's go test must keep in both forms, or "".
var unprivilegedSuites = map[string]string{
	"virtual-tpm-appraisal": "",
	"cluster-databases":     "-race",
}

// unprivilegedSuiteCommand returns the go test command that make -n prints for
// the suite with SUITE_BUILD set to suiteBuild, the text before the command on
// its line, and the whole output. It fails unless exactly one line runs the
// suite.
func unprivilegedSuiteCommand(t *testing.T, suite, suiteBuild string) (cmd, before, out string) {
	t.Helper()
	target := "integration-test-" + suite
	pkgs := "./test/integration/" + suite + "/..."
	// XKMS_DEVCONTAINER is emptied so that a run of this gate inside the
	// devcontainer reads the same recipe as one outside it.
	out, err := makeN(target, "SUITE_BUILD="+suiteBuild, "XKMS_DEVCONTAINER=")
	if err != nil {
		t.Fatalf("make -n %s SUITE_BUILD=%s: %v\n%s", target, suiteBuild, err, out)
	}
	found := 0
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, "go test ")
		if i < 0 || !strings.Contains(line, pkgs) {
			continue
		}
		found++
		before, cmd = line[:i], line[i:]
	}
	if found != 1 {
		t.Fatalf("make -n %s SUITE_BUILD=%s runs go test %s on %d lines, want 1:\n%s", target, suiteBuild, pkgs, found, out)
	}
	return cmd, before, out
}

// TestUnprivilegedSuitesRunDirectly: the target runs go test itself. A worker
// has no --privileged, which the devcontainer asks for, so a devcontainer
// recipe cannot run there.
func TestUnprivilegedSuitesRunDirectly(t *testing.T) {
	for suite, flag := range unprivilegedSuites {
		t.Run(suite, func(t *testing.T) {
			cmd, before, out := unprivilegedSuiteCommand(t, suite, "--build")
			if before != "" {
				t.Errorf("%s must run go test directly, got it after %q", suite, before)
			}
			if flag != "" && !strings.Contains(cmd, " "+flag+" ") {
				t.Errorf("%s runs %q, want %s in it", suite, cmd, flag)
			}
			for _, bad := range []string{"docker", "devcontainer"} {
				if strings.Contains(out, bad) {
					t.Errorf("%s must not use %s on a direct run:\n%s", suite, bad, out)
				}
			}
		})
	}
}

// TestUnprivilegedSuitesUseTheSuiteImageWhenPrebuilt: with SUITE_BUILD empty
// (the CI shards and make integration-test, whose runners need no Go) the
// target runs the same go test command in the suite's own compose project, and
// still not in the devcontainer.
func TestUnprivilegedSuitesUseTheSuiteImageWhenPrebuilt(t *testing.T) {
	for suite := range unprivilegedSuites {
		t.Run(suite, func(t *testing.T) {
			direct, _, _ := unprivilegedSuiteCommand(t, suite, "--build")
			cmd, before, out := unprivilegedSuiteCommand(t, suite, "")
			if cmd != direct {
				t.Errorf("%s runs %q in the suite image and %q directly, want one command", suite, cmd, direct)
			}
			if !strings.HasSuffix(before, "-"+suite+" -f test/integration/"+suite+"/docker-compose.yml run --rm test ") {
				t.Errorf("%s SUITE_BUILD= must run go test in the test service of its own compose project, got it after %q", suite, before)
			}
			if strings.Contains(out, "devcontainer") {
				t.Errorf("%s SUITE_BUILD= must not use the devcontainer:\n%s", suite, out)
			}
		})
	}
}

// TestUnprivilegedSuiteImages: each suite's compose file runs one service in
// the shared suite image with no privilege and no device, and the target
// declares that image alone, so a shard does not pull the devcontainer for it.
func TestUnprivilegedSuiteImages(t *testing.T) {
	const image = "go-xkms-integration-suite"
	mk := readMakefile(t)
	for suite := range unprivilegedSuites {
		t.Run(suite, func(t *testing.T) {
			path := filepath.Join("test", "integration", suite, "docker-compose.yml")
			data, err := os.ReadFile(filepath.Join(repoRoot, path))
			if err != nil {
				t.Fatalf("read %s: %v", path, err)
			}
			var doc struct {
				Services map[string]map[string]any `yaml:"services"`
			}
			if err := yaml.Unmarshal(data, &doc); err != nil {
				t.Fatalf("parse %s: %v", path, err)
			}
			svc, ok := doc.Services["test"]
			if !ok || len(doc.Services) != 1 {
				t.Fatalf("%s must define the test service alone, got %d services", path, len(doc.Services))
			}
			if got, _ := svc["image"].(string); !strings.HasPrefix(got, image+":") {
				t.Errorf("%s: service test runs image %q, want %s", path, got, image)
			}
			for _, key := range []string{"privileged", "devices", "cap_add", "security_opt"} {
				if v, set := svc[key]; set {
					t.Errorf("%s: service test sets %s: %v; the suite needs none", path, key, v)
				}
			}
			words, _ := makeVarWords(mk, "IT_IMAGES.integration-test-"+suite)
			if got := strings.Join(words, " "); got != image {
				t.Errorf("IT_IMAGES.integration-test-%s is %q, want %s", suite, got, image)
			}
		})
	}
}
