package buildgates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// virtualTPMSuiteTarget is the make target of the vTPM layer appraisal suite.
const virtualTPMSuiteTarget = "integration-test-virtual-tpm-appraisal"

// virtualTPMSuiteGoTest is the package pattern the target's go test runs.
const virtualTPMSuiteGoTest = "./test/integration/virtual-tpm-appraisal/..."

// virtualTPMSuiteCommand returns the go test command that make -n prints for
// the suite with SUITE_BUILD set to suiteBuild, the text before the command on
// its line, and the whole output. It fails unless exactly one line runs the
// suite.
func virtualTPMSuiteCommand(t *testing.T, suiteBuild string) (cmd, before, out string) {
	t.Helper()
	// XKMS_DEVCONTAINER is emptied so that a run of this gate inside the
	// devcontainer reads the same recipe as one outside it.
	out, err := makeN(virtualTPMSuiteTarget, "SUITE_BUILD="+suiteBuild, "XKMS_DEVCONTAINER=")
	if err != nil {
		t.Fatalf("make -n %s SUITE_BUILD=%s: %v\n%s", virtualTPMSuiteTarget, suiteBuild, err, out)
	}
	found := 0
	for _, line := range strings.Split(out, "\n") {
		i := strings.Index(line, "go test ")
		if i < 0 || !strings.Contains(line, virtualTPMSuiteGoTest) {
			continue
		}
		found++
		before, cmd = line[:i], line[i:]
	}
	if found != 1 {
		t.Fatalf("make -n %s SUITE_BUILD=%s runs go test %s on %d lines, want 1:\n%s", virtualTPMSuiteTarget, suiteBuild, virtualTPMSuiteGoTest, found, out)
	}
	return cmd, before, out
}

// TestVirtualTPMSuiteRunsDirectly: the suite reads recorded evidence and needs
// no device and no service, so the target runs go test itself. A worker has no
// --privileged, which the devcontainer asks for, so a devcontainer recipe
// cannot run there.
func TestVirtualTPMSuiteRunsDirectly(t *testing.T) {
	_, before, out := virtualTPMSuiteCommand(t, "--build")
	if before != "" {
		t.Errorf("%s must run go test directly, got it after %q", virtualTPMSuiteTarget, before)
	}
	for _, bad := range []string{"docker", "devcontainer"} {
		if strings.Contains(out, bad) {
			t.Errorf("%s must not use %s on a direct run:\n%s", virtualTPMSuiteTarget, bad, out)
		}
	}
}

// TestVirtualTPMSuiteUsesTheSuiteImageWhenPrebuilt: with SUITE_BUILD empty
// (the CI shards and make integration-test, whose runners need no Go) the
// target runs the same go test command in the suite's own compose project, and
// still not in the devcontainer.
func TestVirtualTPMSuiteUsesTheSuiteImageWhenPrebuilt(t *testing.T) {
	direct, _, _ := virtualTPMSuiteCommand(t, "--build")
	cmd, before, out := virtualTPMSuiteCommand(t, "")
	if cmd != direct {
		t.Errorf("%s runs %q in the suite image and %q directly, want one command", virtualTPMSuiteTarget, cmd, direct)
	}
	if !strings.HasSuffix(before, "-virtual-tpm-appraisal -f test/integration/virtual-tpm-appraisal/docker-compose.yml run --rm test ") {
		t.Errorf("%s SUITE_BUILD= must run go test in the test service of its own compose project, got it after %q", virtualTPMSuiteTarget, before)
	}
	if strings.Contains(out, "devcontainer") {
		t.Errorf("%s SUITE_BUILD= must not use the devcontainer:\n%s", virtualTPMSuiteTarget, out)
	}
}

// TestVirtualTPMSuiteImageIsUnprivileged: the suite's compose file runs one
// service in the shared suite image with no privilege and no device, and the
// target declares that image alone, so a shard does not pull the devcontainer
// for it.
func TestVirtualTPMSuiteImageIsUnprivileged(t *testing.T) {
	const image = "go-xkms-integration-suite"
	path := filepath.Join("test", "integration", "virtual-tpm-appraisal", "docker-compose.yml")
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
	mk := readMakefile(t)
	words, _ := makeVarWords(mk, "IT_IMAGES."+virtualTPMSuiteTarget)
	if got := strings.Join(words, " "); got != image {
		t.Errorf("IT_IMAGES.%s is %q, want %s", virtualTPMSuiteTarget, got, image)
	}
}
