package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const vtpmInstancesTarget = "integration-test-vtpm-instances"

// rootSuiteTargets maps each target that runs its suite as root to the
// directory of that suite.
var rootSuiteTargets = map[string]string{
	vtpmInstancesTarget: "./test/integration/vtpm-instances",
	// SPEC row luks-key-release: a modified block fails to read (#4064).
	"integration-test-luks-key-release-root": "./test/integration/luks-key-release",
}

// runRootSuite runs scripts/run-root-suite.sh as uid (a fake id on PATH)
// over a test binary that prints out and exits with code. It returns the
// script's output, its error and the binary's path.
func runRootSuite(t *testing.T, uid, out, code string) (string, string, error) {
	t.Helper()
	dir := t.TempDir()
	writeExecutable(t, filepath.Join(dir, "id"), "#!/bin/sh\necho "+uid+"\n")
	binary := filepath.Join(dir, "suite.test")
	writeExecutable(t, binary, "#!/bin/sh\necho 'suite ran'\nprintf '%s\\n' '"+out+"'\nexit "+code+"\n")
	cmd := exec.Command("bash", filepath.Join(repoRoot, "scripts", "run-root-suite.sh"), vtpmInstancesTarget, binary)
	cmd.Env = append(os.Environ(), "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	got, err := cmd.CombinedOutput()
	return string(got), binary, err
}

// TestRootSuiteFailsOnASkip holds that a suite run as root passes only when
// its binary passes, at least one test ran and none was skipped.
func TestRootSuiteFailsOnASkip(t *testing.T) {
	for name, tc := range map[string]struct {
		out, code string
		want      string // in the output of a failure; empty for a pass
	}{
		"all pass":        {"--- PASS: TestA (0.00s)\nPASS", "0", ""},
		"one skipped":     {"--- PASS: TestA (0.00s)\n--- SKIP: TestB (0.00s)\nPASS", "0", "skipped"},
		"subtest skipped": {"--- PASS: TestA (0.00s)\n    --- SKIP: TestA/b (0.00s)\nPASS", "0", "skipped"},
		"none ran":        {"testing: warning: no tests to run\nPASS", "0", "no test"},
		"binary fails":    {"--- FAIL: TestA (0.00s)\nFAIL", "1", "--- FAIL: TestA"},
	} {
		t.Run(name, func(t *testing.T) {
			out, binary, err := runRootSuite(t, "0", tc.out, tc.code)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("a passing suite failed: %v\n%s", err, out)
				}
			} else if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("err = %v, want a failure naming %q:\n%s", err, tc.want, out)
			}
			if _, err := os.Stat(binary); !os.IsNotExist(err) {
				t.Errorf("the test binary is left for a later run to reuse: %v", err)
			}
		})
	}
}

// TestRootSuiteRefusesANormalUser holds that a run that is not root names
// the target and runs nothing.
func TestRootSuiteRefusesANormalUser(t *testing.T) {
	out, _, err := runRootSuite(t, "1000", "--- PASS: TestA (0.00s)", "0")
	if err == nil || !strings.Contains(out, vtpmInstancesTarget+": not root") {
		t.Fatalf("err = %v, want a refusal naming %s:\n%s", err, vtpmInstancesTarget, out)
	}
	if strings.Contains(out, "suite ran") {
		t.Fatalf("the suite ran as a normal user:\n%s", out)
	}
}

// runRootTargetFromHost runs target outside the devcontainer against a
// docker that logs its calls and fails the exec of a go command with goExit.
// It returns make's output, the devcontainer's `bash -c` calls and the error.
func runRootTargetFromHost(t *testing.T, target, goExit string) (string, []string, error) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "docker.log")
	writeExecutable(t, filepath.Join(dir, "docker"), "#!/bin/sh\necho \"$*\" >> "+log+"\ncase \"$*\" in *' test -c '*) exit "+goExit+" ;; esac\nexit 0\n")
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "XKMS_DEVCONTAINER=") && !strings.HasPrefix(kv, "exec_user=") {
			env = append(env, kv)
		}
	}
	env = append(env, "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err := runMakeReal(t, env, target, "IT_PROJECT=go-xkms-ci-7-1-8", "GOMODAUTH_FILE="+filepath.Join(dir, "gomodauth.env"))
	logged, readErr := os.ReadFile(log)
	if readErr != nil {
		t.Fatalf("docker was never called: %v\n%s", readErr, out)
	}
	var execs []string
	for _, call := range strings.Split(string(logged), "\n") {
		if strings.Contains(call, " devcontainer bash -c ") {
			execs = append(execs, call)
		}
	}
	return out, execs, err
}

// TestRootSuiteTargetsRunOnlyTheBinaryAsRoot holds that the normal user
// compiles the suite and root runs nothing but the compiled binary: a go
// command run as root leaves files the normal user cannot write in the caches.
func TestRootSuiteTargetsRunOnlyTheBinaryAsRoot(t *testing.T) {
	for target, dir := range rootSuiteTargets {
		t.Run(target, func(t *testing.T) {
			out, execs, err := runRootTargetFromHost(t, target, "0")
			if err != nil {
				t.Fatalf("%s failed: %v\n%s", target, err, out)
			}
			if len(execs) != 2 {
				t.Fatalf("want a build and a run in the devcontainer, got %q", execs)
			}
			build, run := execs[0], execs[1]
			if strings.Contains(build, "--user") || !strings.Contains(build, " test -c ") || !strings.Contains(build, dir) {
				t.Errorf("the build is not a go test -c of the suite as the normal user: %s", build)
			}
			if !strings.Contains(run, " exec -T --user 0:0 ") || !strings.Contains(run, "scripts/run-root-suite.sh "+target+" ") {
				t.Errorf("the run is not scripts/run-root-suite.sh as root: %s", run)
			}
			if strings.Contains(run, " test -c ") || strings.Contains(run, "go test") {
				t.Errorf("root runs a go command: %s", run)
			}

			out, execs, err = runRootTargetFromHost(t, target, "1")
			if err == nil || len(execs) != 1 {
				t.Fatalf("a failed build did not stop the target: err = %v, execs %q\n%s", err, execs, out)
			}
		})
	}
}
