package buildgates

import (
	"strings"
	"testing"
)

// NewKeyProtector (pkg/enclaveprovider/confidentialvm) refuses a build without
// GOEXPERIMENT=runtimesecret, and test-go builds without it, so CI exercises
// the erasure build only through test-runtimesecret, which make test (and so
// make coverage) runs (#2380).
func TestMakeTestRunsTheRuntimeSecretBuild(t *testing.T) {
	makefile := readMakefile(t)
	testRecipe, ok := makeRecipe(makefile, "test")
	if !ok {
		t.Fatal("the Makefile has no test rule")
	}
	if !strings.Contains(testRecipe, "$(MAKE) --no-print-directory test-runtimesecret\n") {
		t.Error("make test does not run test-runtimesecret: CI never builds the confidentialvm erasure implementation")
	}
	recipe, ok := makeRecipe(makefile, "test-runtimesecret")
	if !ok {
		t.Fatal("the Makefile has no test-runtimesecret rule")
	}
	for _, want := range []string{
		"GOEXPERIMENT=runtimesecret",
		"./pkg/enclaveprovider/confidentialvm/",
		"--- PASS: TestKeyProtector_ErasesTheKeyScheduleUnderRuntimeSecret",
		"--- PASS: TestBlob_RoundTripsAndRefusesEveryAlteredByte",
		"--- PASS: TestUnprotect_LeavesTheKeyUnchangedWhenCleanupFails",
	} {
		if !strings.Contains(recipe, want) {
			t.Errorf("test-runtimesecret recipe lacks %q", want)
		}
	}
	if !strings.Contains(makefile, "\n## test-runtimesecret:") {
		t.Error("test-runtimesecret has no `## test-runtimesecret:` help line")
	}
}
