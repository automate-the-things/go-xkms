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

// kubernetesDockerUserFake is a docker CLI for the integration target run
// from the host: it runs the devcontainer's `sh -c` step itself, with stat
// printing $FAKE_SOCK_GID as the socket's group and id printing 1000, and
// answers every other call with success.
const kubernetesDockerUserFake = `#!/bin/sh
echo "$*" >> "$FAKE_LOG"
for last; do :; done
case "$*" in
"ps "*) echo c0ffee ;;
*" devcontainer sh -c "*) PATH="$FAKE_TOOLS:$PATH" sh -c "$last"; exit $? ;;
esac
exit 0
`

// runKubernetesTargetFromHost runs integration-test-kubernetes outside the
// devcontainer against kubernetesDockerUserFake with the socket owned by gid,
// and returns make's output, its error and the docker calls.
func runKubernetesTargetFromHost(t *testing.T, gid string) (out, calls string, err error) {
	t.Helper()
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(dir, "docker"): kubernetesDockerUserFake,
		filepath.Join(tools, "stat"): "#!/bin/sh\necho \"$FAKE_SOCK_GID\"\n",
		filepath.Join(tools, "id"):   "#!/bin/sh\necho 1000\n",
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	log := filepath.Join(dir, "docker.log")
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "XKMS_DEVCONTAINER=") && !strings.HasPrefix(kv, "exec_user=") {
			env = append(env, kv)
		}
	}
	env = append(env, "MAKEFLAGS=", "MFLAGS=", "MAKELEVEL=", "FAKE_LOG="+log, "FAKE_TOOLS="+tools, "FAKE_SOCK_GID="+gid,
		"PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	out, err = runMakeReal(t, env, "integration-test-kubernetes", "IT_PROJECT="+harnessCleanupProject,
		"GOMODAUTH_FILE="+filepath.Join(dir, "gomodauth.env"))
	logged, _ := os.ReadFile(log)
	return out, string(logged), err
}

// TestKubernetesIntegrationTargetRunsGoTestWithSocketGroup: the suite's go
// test calls docker on the host's socket, whose group the devcontainer's user
// is not in; the target execs that one command as the same user with the
// socket's group, and refuses a socket of group 0 without running it.
func TestKubernetesIntegrationTargetRunsGoTestWithSocketGroup(t *testing.T) {
	out, calls, err := runKubernetesTargetFromHost(t, "998")
	if err != nil {
		t.Fatalf("integration-test-kubernetes failed:\n%s\ndocker calls:\n%s", out, calls)
	}
	var goTest string
	for _, c := range strings.Split(calls, "\n") {
		if strings.Contains(c, " bash -c ") && strings.Contains(c, "./test/integration/kubernetes/") {
			goTest = c
		}
	}
	if !strings.Contains(goTest, " exec -T --user 1000:998 -e XKMS_CALLER_GOFLAGS=") || !strings.Contains(goTest, " devcontainer bash -c ") {
		t.Fatalf("the go test exec %q does not run as uid 1000 with the socket's group 998; docker calls:\n%s", goTest, calls)
	}

	out, calls, err = runKubernetesTargetFromHost(t, "0")
	if err == nil {
		t.Fatalf("integration-test-kubernetes ran with a socket of group 0:\n%s", out)
	}
	if strings.Contains(calls, " bash -c ") {
		t.Fatalf("the go test ran although the socket's group is 0; docker calls:\n%s", calls)
	}
	if !strings.Contains(out, "docker socket group in the devcontainer is unreadable or root") {
		t.Fatalf("no refusal message:\n%s", out)
	}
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
