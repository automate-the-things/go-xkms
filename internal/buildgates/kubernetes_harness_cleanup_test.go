package buildgates

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// harnessCleanupProject is the run the cleanup tests name: a CI compose
// namespace, which is COMPOSE_NS exactly.
const harnessCleanupProject = "go-xkms-ci-7-1-10"

// harnessFakeDocker puts a docker on PATH that logs each call's arguments to the
// returned file and answers `docker ps` with one container id, c0ffee.
func harnessFakeDocker(t *testing.T) (env []string, log string) {
	t.Helper()
	return harnessFakeDockerPS(t, "echo c0ffee")
}

// harnessFakeDockerPS is harnessFakeDocker with ps answering by the shell
// command ps; every other call succeeds.
func harnessFakeDockerPS(t *testing.T, ps string) (env []string, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "docker.log")
	script := "#!/bin/sh\necho \"$*\" >> " + log + "\ncase \"$1\" in ps) " + ps + " ;; esac\nexit 0\n"
	if err := os.WriteFile(filepath.Join(dir, "docker"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	env = append(os.Environ(), "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=", "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return env, log
}

// runMakeReal runs make for real (not -n) in the repository root.
func runMakeReal(t *testing.T, env []string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("make", append([]string{"--no-print-directory", "-C", repoRoot}, args...)...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// assertHarnessRemoved holds that the docker log shows this run's harness
// containers looked up by their run label and removed.
func assertHarnessRemoved(t *testing.T, log, out string) {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("docker was never called: %v\n%s", err, out)
	}
	calls := string(b)
	if !strings.Contains(calls, "ps -aq --filter label=xkms-kubernetes-harness.run="+harnessCleanupProject+"\n") {
		t.Errorf("no docker ps by the run label of %s:\n%s\nmake:\n%s", harnessCleanupProject, calls, out)
	}
	if !strings.Contains(calls, "rm -f -v c0ffee\n") {
		t.Errorf("the run's harness container was not removed:\n%s\nmake:\n%s", calls, out)
	}
}

// TestKubernetesIntegrationTargetRemovesHarnessAfterFailedGoTest holds that
// integration-test-kubernetes removes the run's harness containers when go
// test fails (a -timeout panic skips the test's own cleanup), and still
// fails with go test's exit code.
func TestKubernetesIntegrationTargetRemovesHarnessAfterFailedGoTest(t *testing.T) {
	env, log := harnessFakeDocker(t)
	env = append(env, "XKMS_DEVCONTAINER=1")
	out, err := runMakeReal(t, env, "integration-test-kubernetes", "GO=false", "IT_PROJECT="+harnessCleanupProject)
	if err == nil {
		t.Fatalf("integration-test-kubernetes passed with a failing go test:\n%s", out)
	}
	assertHarnessRemoved(t, log, out)
}

// TestCleanTestContainersRemovesKubernetesHarnessOfRun holds that
// clean-test-containers, which CI's teardown runs if: always(), removes the
// harness containers of a cancelled job's run.
func TestCleanTestContainersRemovesKubernetesHarnessOfRun(t *testing.T) {
	env, log := harnessFakeDocker(t)
	out, err := runMakeReal(t, env, "clean-test-containers", "IT_PROJECT="+harnessCleanupProject, "BUILD_DIR="+t.TempDir())
	if err != nil {
		t.Fatalf("make clean-test-containers: %v\n%s", err, out)
	}
	assertHarnessRemoved(t, log, out)
}


// TestKubernetesHarnessCleanupFailsWhenDockerCannotList holds that the
// harness cleanup fails, not passes for a clean run, when docker cannot list
// the run's containers: an unreachable daemon leaves them all behind.
func TestKubernetesHarnessCleanupFailsWhenDockerCannotList(t *testing.T) {
	env, _ := harnessFakeDockerPS(t, "echo 'Cannot connect to the Docker daemon' >&2; exit 1")
	env = append(env, "XKMS_DEVCONTAINER=1")
	out, err := runMakeReal(t, env, "integration-test-kubernetes", "GO=true", "IT_PROJECT="+harnessCleanupProject)
	if err == nil {
		t.Fatalf("integration-test-kubernetes passed although docker could not list the harness containers:\n%s", out)
	}
	if !strings.Contains(out, "could not be listed") {
		t.Errorf("make did not say the harness containers could not be listed:\n%s", out)
	}
}

// TestDevcontainerCleanRemovesKubernetesHarnessAfterDown holds that
// devcontainer-clean, which CI's teardown runs if: always() after
// clean-test-containers, stops the stack, then removes the run's harness
// containers, then takes the stack down with its volumes: a cancelled job's
// go test runs on in the devcontainer and can start harness containers after
// clean-test-containers has run, and a harness container holds the
// devcontainer's named volumes (--volumes-from), which down -v cannot remove
// while it exists.
func TestDevcontainerCleanRemovesKubernetesHarnessAfterDown(t *testing.T) {
	env, log := harnessFakeDocker(t)
	out, err := runMakeReal(t, env, "devcontainer-clean", "IT_PROJECT="+harnessCleanupProject)
	if err != nil {
		t.Fatalf("make devcontainer-clean: %v\n%s", err, out)
	}
	assertHarnessRemoved(t, log, out)
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := string(b)
	stop := strings.Index(calls, " --profile quicbaas stop\n")
	ps := strings.Index(calls, "ps -aq --filter label=")
	rm := strings.Index(calls, "rm -f -v c0ffee\n")
	down := strings.Index(calls, " down -v ")
	if stop < 0 || ps < stop {
		t.Errorf("the harness containers were not looked up after the devcontainer stack stopped:\n%s", calls)
	}
	if down < 0 || rm < 0 || down < rm {
		t.Errorf("the devcontainer stack's volumes were removed before the harness containers that hold them:\n%s", calls)
	}
}
