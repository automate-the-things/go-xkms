// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package buildgates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// make -n still runs every recipe line that names $(MAKE), whole: a line that
// also runs tests or docker does so in a dry run (#3987).

// recordingStub writes an executable that appends its arguments to a log and
// succeeds, and returns the paths of both.
func recordingStub(t *testing.T, name string) (stub, log string) {
	t.Helper()
	dir := t.TempDir()
	stub, log = filepath.Join(dir, name), filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\necho \"" + name + " $*\" >> '" + log + "'\n"
	if err := os.WriteFile(stub, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return stub, log
}

func readCalls(t *testing.T, log string) string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(data)
}

func TestMakeDryRunRunsNoTest(t *testing.T) {
	stub, log := recordingStub(t, "go")
	for _, target := range []string{"test-go", "coverage-awskms", "coverage-azurekv"} {
		out, err := makeN(target, "GO="+stub, "COVERAGE_DIR="+t.TempDir())
		if err != nil {
			t.Fatalf("make -n %s: %v\n%s", target, err, out)
		}
		if !strings.Contains(out, stub+" test ") {
			t.Errorf("make -n %s does not print its test command:\n%s", target, out)
		}
	}
	for _, call := range nonEmptyLines(readCalls(t, log)) {
		if strings.HasPrefix(call, "go test") {
			t.Errorf("make -n ran %q", call)
		}
	}
}

func TestMakeDryRunStartsNoContainer(t *testing.T) {
	stub, log := recordingStub(t, "docker")
	t.Setenv("PATH", filepath.Dir(stub)+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("XKMS_DEVCONTAINER", "")
	for _, target := range []string{"integration-test-kms-key-state", "integration-test-pkcs11-tool", "integration-test-sdk-go-remote"} {
		if out, err := makeN(target); err != nil {
			t.Fatalf("make -n %s: %v\n%s", target, err, out)
		}
	}
	for _, call := range nonEmptyLines(readCalls(t, log)) {
		if regexp.MustCompile(`\b(run|up|build|exec|down|rm|kill)\b`).MatchString(call) {
			t.Errorf("make -n ran %q", call)
		}
	}
	if err := os.WriteFile(log, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := makeN("integration-images-pull", "INTEGRATION_IMAGE_REFS=image=registry.invalid/image@sha256:0")
	if err != nil {
		t.Fatalf("make -n integration-images-pull: %v\n%s", err, out)
	}
	if !strings.Contains(out, "docker image inspect") {
		t.Errorf("make -n integration-images-pull does not print its docker command:\n%s", out)
	}
	for _, call := range nonEmptyLines(readCalls(t, log)) {
		t.Errorf("make -n integration-images-pull ran %q", call)
	}
}

// dryRunEffect matches a command make -n must not run.
var dryRunEffect = regexp.MustCompile(`\$\(GO\) test|\$\(GOTEST\)|\bgo test |\bdocker (run|compose|build|push|pull|image)\b|\$\(DOCKER_COMPOSE\)|ci-registry\.sh handoff`)

// dryRunProblems returns the recipe lines of mk that name $(MAKE) and match
// dryRunEffect. A define body is left out: make decides on the line that calls it.
func dryRunProblems(mk string) []string {
	var problems []string
	inDefine := false
	for _, line := range strings.Split(strings.ReplaceAll(mk, "\\\n", " "), "\n") {
		switch {
		case strings.HasPrefix(line, "define "):
			inDefine = true
		case line == "endef":
			inDefine = false
		case inDefine || !strings.HasPrefix(line, "\t"):
		case strings.Contains(line, "$(MAKE)") || strings.Contains(line, "${MAKE}"):
			if m := dryRunEffect.FindString(line); m != "" {
				problems = append(problems, m+" in: "+strings.TrimSpace(line))
			}
		}
	}
	return problems
}

func TestNoRecipeLineJoinsMakeWithACommand(t *testing.T) {
	for _, p := range dryRunProblems(readMakefile(t)) {
		t.Errorf("make -n runs %s", p)
	}
}

func TestDryRunProblems(t *testing.T) {
	const mk = "a:\n\t@$(GO) test ./... && \\\n\t\t$(MAKE) report\n\t@$(GO) test ./x\n\t@$(MAKE) b\ndefine m\n\t$(GO) test; $(MAKE) c\nendef\n"
	if got := dryRunProblems(mk); len(got) != 1 || !strings.HasPrefix(got[0], "$(GO) test in: ") {
		t.Errorf("problems = %q, want the one joined line", got)
	}
}
