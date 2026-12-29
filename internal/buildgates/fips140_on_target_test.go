package buildgates

import (
	"strings"
	"testing"
)

// The defaults of pkg/crypto/fips and pkg/cryptoagility follow the FIPS state
// the process started in, and test-go runs only the state that is off. The
// per-package coverage report runs both but never fails CI, so make test and
// CI's coverage-extras each run test-fips140-on.
func TestFIPSStateTestsRunInALaneThatFails(t *testing.T) {
	makefile := readMakefile(t)
	for _, target := range []string{"test", "coverage-extras"} {
		recipe, ok := makeRecipe(makefile, target)
		if !ok {
			t.Fatalf("the Makefile has no %s rule", target)
		}
		if !strings.Contains(recipe, "\t@$(MAKE) --no-print-directory test-fips140-on\n") {
			t.Errorf("make %s does not run test-fips140-on, or ignores its result", target)
		}
	}
	recipe, ok := makeRecipe(makefile, "test-fips140-on")
	if !ok {
		t.Fatal("the Makefile has no test-fips140-on rule")
	}
	// The whole line, so nothing after the packages can drop the exit status.
	const run = "\t@GODEBUG=fips140=on $(GOTEST) -count=1 -timeout $(UNIT_TEST_TIMEOUT) ./pkg/crypto/fips/... ./pkg/cryptoagility/...\n"
	if !strings.Contains(recipe, run) {
		t.Errorf("test-fips140-on recipe lacks the line %q", run)
	}
}
