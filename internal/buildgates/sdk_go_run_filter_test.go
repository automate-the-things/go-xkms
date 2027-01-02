package buildgates

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const (
	// sdkGoSuiteDir is the package integration-test-sdk-go runs a -run
	// selection of.
	sdkGoSuiteDir = "test/integration/sdk/go"

	// sdkGoOTATestFile holds the OTA image key tests, all of which the target
	// runs.
	sdkGoOTATestFile = sdkGoSuiteDir + "/ota_image_key_integration_test.go"
)

// sdkGoRunFlag finds the -run regex of a go test over
// ./test/integration/sdk/go/... in a recipe.
var sdkGoRunFlag = regexp.MustCompile(`\./test/integration/sdk/go/\.\.\.[^"\n]*?-run '([^']*)'`)

// TestSDKGoTargetRunsTheOTAImageKeyTests holds the -run filter of
// integration-test-sdk-go to the tests it names: it selects every test of the
// OTA image key file, and each of its alternatives selects a test, so a renamed
// test fails here instead of no longer running.
func TestSDKGoTargetRunsTheOTAImageKeyTests(t *testing.T) {
	recipe, ok := makeRecipe(readMakefile(t), "integration-test-sdk-go")
	if !ok {
		t.Fatal("the Makefile has no integration-test-sdk-go rule")
	}
	found := sdkGoRunFlag.FindAllStringSubmatch(recipe, -1)
	if len(found) != 1 {
		t.Fatalf("integration-test-sdk-go passes %d -run filters to go test over ./%s/..., want 1", len(found), sdkGoSuiteDir)
	}
	// A recipe writes $$ for the $ the shell gets.
	filter := strings.ReplaceAll(found[0][1], "$$", "$")
	selects, err := regexp.Compile(filter)
	if err != nil {
		t.Fatalf("integration-test-sdk-go: -run %q: %v", filter, err)
	}

	ota, unplaced := integrationTestNames(t, filepath.Join(repoRoot, sdkGoOTATestFile))
	for _, name := range unplaced {
		t.Errorf("%s in %s is named as a test but its signature is not func(*testing.T)", name, sdkGoOTATestFile)
	}
	if len(ota) == 0 {
		t.Errorf("found no integration-tagged top-level tests in %s", sdkGoOTATestFile)
	}
	for _, name := range ota {
		if !selects.MatchString(name) {
			t.Errorf("integration-test-sdk-go does not run %s: -run %q does not select it", name, filter)
		}
	}

	names, _ := integrationTestNames(t, filepath.Join(repoRoot, sdkGoSuiteDir))
	for _, alternative := range strings.Split(filter, "|") {
		re, err := regexp.Compile(alternative)
		if err != nil {
			t.Fatalf("integration-test-sdk-go: -run alternative %q: %v", alternative, err)
		}
		selected := false
		for _, name := range names {
			selected = selected || re.MatchString(name)
		}
		if !selected {
			t.Errorf("integration-test-sdk-go: -run alternative %q selects no test in %s", alternative, sdkGoSuiteDir)
		}
	}
}
