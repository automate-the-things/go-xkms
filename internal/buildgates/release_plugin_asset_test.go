package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestMakefilePluginBuildIsPureGo: the Makefile's plugin recipe carries the
// release's tags, so CI's build of it (make test-kubernetes) is the release
// build.
func TestMakefilePluginBuildIsPureGo(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot, "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	mk := string(data)
	if !strings.Contains(mk, `CGO_ENABLED=0 $(GO) build -buildvcs=false -tags "$(call go_tags,kubernetes gms_pure_go)"`) {
		t.Error("build-kubernetes-kms does not build with CGO_ENABLED=0 and the tags kubernetes gms_pure_go")
	}
	for _, target := range []string{"coverage-extras", "test"} {
		re := regexp.MustCompile(`(?m)^` + target + `:[^\n]*\n(?:\t[^\n]*\n)*?\t@\$\(MAKE\) --no-print-directory test-kubernetes\n`)
		if !re.MatchString(mk) {
			t.Errorf("make %s does not run test-kubernetes: CI skips the plugin's tests", target)
		}
	}
}
