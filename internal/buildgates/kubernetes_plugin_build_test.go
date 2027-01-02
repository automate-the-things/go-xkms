package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// pluginTagsFlag is the -tags flag of a go build command, with its value
// quoted or bare.
var pluginTagsFlag = regexp.MustCompile(`\s-tags[= ](?:"([^"]*)"|'([^']*)'|(\S+))`)

// pluginBuildCommand returns the one command of a script that builds the KMS
// v2 plugin, its continuation lines joined.
func pluginBuildCommand(t *testing.T, source, script string) string {
	t.Helper()
	var found []string
	for _, l := range nonEmptyLines(strings.ReplaceAll(script, "\\\n", " ")) {
		if strings.Contains(l, " build ") && strings.HasSuffix(l, "./cmd/xkms-kubernetes-kms") {
			found = append(found, l)
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s holds %d commands that build ./cmd/xkms-kubernetes-kms, want one: %q", source, len(found), found)
	}
	return found[0]
}

// pluginBuildTags returns the sorted tag set of a plugin build command.
func pluginBuildTags(t *testing.T, source, command string) []string {
	t.Helper()
	m := pluginTagsFlag.FindStringSubmatch(command)
	if m == nil {
		t.Fatalf("%s builds the plugin with no -tags: %s", source, command)
	}
	tags := strings.FieldsFunc(m[1]+m[2]+m[3], func(r rune) bool { return r == ',' || r == ' ' })
	slices.Sort(tags)
	return tags
}

// TestKubernetesPlugin_BuildTagsMatchTheRelease asserts make
// build-kubernetes-kms and scripts/release-build.sh build the KMS v2 plugin
// with cgo off and one tag set, which holds gms_pure_go; the release adds only
// its FIPS suffix (#3071).
func TestKubernetesPlugin_BuildTagsMatchTheRelease(t *testing.T) {
	const fipsSuffix = "${fips_tag}"
	raw, err := os.ReadFile(filepath.Join(repoRoot, releaseBuildScript))
	if err != nil {
		t.Fatalf("read %s: %v", releaseBuildScript, err)
	}
	recipe := pluginBuildCommand(t, "make build-kubernetes-kms", runGoTestPkgsMake(t, "-n", "build-kubernetes-kms"))
	release := pluginBuildCommand(t, releaseBuildScript, string(raw))
	for source, command := range map[string]string{"make build-kubernetes-kms": recipe, releaseBuildScript: release} {
		if !strings.HasPrefix(command, "CGO_ENABLED=0 ") {
			t.Errorf("%s does not build the plugin with CGO_ENABLED=0: %s", source, command)
		}
	}
	if !strings.Contains(release, fipsSuffix) {
		t.Errorf("%s builds the plugin without %s, which a FIPS leg needs: %s", releaseBuildScript, fipsSuffix, release)
	}

	recipeTags := pluginBuildTags(t, "make build-kubernetes-kms", recipe)
	releaseTags := pluginBuildTags(t, releaseBuildScript, strings.ReplaceAll(release, fipsSuffix, ""))
	if !slices.Equal(recipeTags, releaseTags) {
		t.Errorf("make build-kubernetes-kms builds the plugin with tags %q, %s with %q: want one set", recipeTags, releaseBuildScript, releaseTags)
	}
	for _, tag := range []string{"kubernetes", "gms_pure_go"} {
		if !slices.Contains(recipeTags, tag) {
			t.Errorf("make build-kubernetes-kms builds the plugin with tags %q, without %s", recipeTags, tag)
		}
	}
}

// TestKubernetesPlugin_AssertBuildTagsScript runs the shell test of
// scripts/assert-build-tags.sh, the check that the default build links no
// k8s.io package, so a go list that fails cannot pass it (#3071).
func TestKubernetesPlugin_AssertBuildTagsScript(t *testing.T) {
	cmd := exec.Command("sh", "test/scripts/assert-build-tags.test.sh")
	cmd.Dir = repoRoot
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("test/scripts/assert-build-tags.test.sh: %v\n%s", err, out)
	}
}
