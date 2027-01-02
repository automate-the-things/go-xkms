package buildgates

import (
	"regexp"
	"strings"
	"testing"
)

// TestCLISuiteRecipePrintsServerLogOnFailure pins the failure path of
// integration-test-cli: the EXIT trap of its compose run is the teardown the
// API suites share, and that teardown prints the xkms-server log of a failed
// run before it removes the stack and its volumes.
func TestCLISuiteRecipePrintsServerLogOnFailure(t *testing.T) {
	makefile := readMakefile(t)
	recipe := mustMakeRecipe(t, makefile, "integration-test-cli")

	var runLine string
	for _, l := range strings.Split(recipe, "\n") {
		if strings.HasSuffix(strings.TrimSpace(l), " run --rm integration-tests") {
			runLine = l
			break
		}
	}
	if runLine == "" {
		t.Fatalf("integration-test-cli has no compose run of the integration-tests service:\n%s", recipe)
	}
	trap := regexp.MustCompile(`trap '([^']*)' EXIT\b`).FindStringSubmatch(runLine)
	if trap == nil {
		t.Fatalf("the compose run has no EXIT trap for its failure path:\n%s", runLine)
	}
	if trap[1] != "$(API_STACK_TEARDOWN)" {
		t.Errorf("the EXIT trap is not the shared $(API_STACK_TEARDOWN): %s", trap[1])
	}

	def := regexp.MustCompile(`(?m)^API_STACK_TEARDOWN[ \t]*:?=[ \t]*(.*)$`).FindStringSubmatch(makefile)
	if def == nil {
		t.Fatal("the Makefile does not define API_STACK_TEARDOWN")
	}
	body := def[1]
	if !strings.HasPrefix(body, "rc=$$?;") {
		t.Errorf("the shared teardown does not save the run's exit status first: %s", body)
	}
	logs := regexp.MustCompile(`if \[ "\$\$rc" -ne 0 \]; then [^;]*\blogs [^;]*\bxkms-server\b[^;]*; fi`).FindStringIndex(body)
	if logs == nil {
		t.Fatalf("the shared teardown does not print the xkms-server log of a failed run: %s", body)
	}
	down := strings.Index(body, " down -v")
	if down < 0 {
		t.Fatalf("the shared teardown does not remove the stack: %s", body)
	}
	if down < logs[1] {
		t.Errorf("the shared teardown removes the stack before it prints the server log: %s", body)
	}
}
