package buildgates

import (
	"regexp"
	"slices"
	"strings"
	"testing"
)

// goTestTagsFlag matches the -tags value of a go test command line.
var goTestTagsFlag = regexp.MustCompile(`-tags=(?:'([^']*)'|"([^"]*)"|(\S+))`)

// TestKubernetesIntegrationTargetCarriesCoreTags holds that the stock API
// server acceptance suite builds with the codec tags (CORE_TAGS): its fixture
// opens a go-qrdb-backed key-version DAO, which needs a codec (#3476).
func TestKubernetesIntegrationTargetCarriesCoreTags(t *testing.T) {
	core, ok := makeVarWords(readMakefile(t), "CORE_TAGS")
	if !ok || len(core) == 0 {
		t.Fatal("Makefile: no CORE_TAGS")
	}
	out, err := makeN("integration-test-kubernetes")
	if err != nil {
		t.Fatalf("make -n integration-test-kubernetes: %v\n%s", err, out)
	}
	var tags []string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "./test/integration/kubernetes/") {
			continue
		}
		if m := goTestTagsFlag.FindStringSubmatch(line); m != nil {
			tags = strings.FieldsFunc(m[1]+m[2]+m[3], func(r rune) bool { return r == ',' || r == ' ' })
		}
	}
	if tags == nil {
		t.Fatalf("make -n integration-test-kubernetes runs no go test of ./test/integration/kubernetes/ with -tags:\n%s", out)
	}
	for _, want := range append([]string{"integration", "kubernetes"}, core...) {
		if !slices.Contains(tags, want) {
			t.Errorf("integration-test-kubernetes tests with tags %q, missing %s", tags, want)
		}
	}
}

// TestKubernetesIntegrationTargetCarriesRunIdentity holds that the stock API
// server acceptance suite runs with XKMS_K8S_RUN set to the run's compose
// namespace: the harness names its containers with it, and only a name under
// the CI prefix (go-xkms-ci-) is one the stale-stack reaper removes after a
// job that died before its own cleanup.
func TestKubernetesIntegrationTargetCarriesRunIdentity(t *testing.T) {
	const project = "go-xkms-ci-7-1-10"
	out, err := makeN("integration-test-kubernetes", "IT_PROJECT="+project)
	if err != nil {
		t.Fatalf("make -n integration-test-kubernetes: %v\n%s", err, out)
	}
	found := false
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "./test/integration/kubernetes/") {
			continue
		}
		found = true
		if !strings.Contains(line, "XKMS_K8S_RUN="+project+" ") {
			t.Errorf("integration-test-kubernetes runs go test without XKMS_K8S_RUN=%s:\n%s", project, line)
		}
	}
	if !found {
		t.Fatalf("make -n integration-test-kubernetes runs no go test of ./test/integration/kubernetes/:\n%s", out)
	}
}
