//go:build integration && kubernetes && linux

package kubernetes

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// startTied starts cmd so that it ends with the test process, however that
// ends. A go test -timeout panic skips every t.Cleanup, so a child started
// plainly outlives the test binary, holding its socket and files. The kernel
// sends the child SIGKILL when the thread that started it exits
// (PR_SET_PDEATHSIG); that thread stays locked to the goroutine that waits
// for the child, so it exits only once the child is reaped or with the
// process. The returned channel receives cmd.Wait's result.
func startTied(cmd *exec.Cmd) (<-chan error, error) {
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Pdeathsig = syscall.SIGKILL
	started := make(chan error, 1)
	done := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		started <- nil
		done <- cmd.Wait()
	}()
	if err := <-started; err != nil {
		return nil, err
	}
	return done, nil
}

// tiedHelperEnv makes TestStartTied_ChildEndsWithAbruptlyEndedTestProcess
// run as the test process that ends abruptly.
const tiedHelperEnv = "XKMS_K8S_TIED_HELPER"

// TestStartTied_ChildEndsWithAbruptlyEndedTestProcess holds that a child
// started with startTied does not outlive a test process that panics the way
// go test's -timeout does, with no cleanup run.
func TestStartTied_ChildEndsWithAbruptlyEndedTestProcess(t *testing.T) {
	if os.Getenv(tiedHelperEnv) == "1" {
		child := exec.Command("sleep", "600")
		if _, err := startTied(child); err != nil {
			fmt.Printf("start: %v\n", err)
			os.Exit(3)
		}
		fmt.Printf("child %d\n", child.Process.Pid)
		panic("test timed out")
	}
	helper := exec.Command(os.Args[0], "-test.run=^TestStartTied_ChildEndsWithAbruptlyEndedTestProcess$", "-test.count=1")
	helper.Env = append(os.Environ(), tiedHelperEnv+"=1")
	var stderr bytes.Buffer
	helper.Stderr = &stderr
	out, err := helper.Output()
	if err == nil {
		t.Fatalf("the helper test process did not end abruptly:\n%s", out)
	}
	pid := 0
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if _, err := fmt.Sscanf(sc.Text(), "child %d", &pid); err == nil {
			break
		}
	}
	if pid <= 0 {
		t.Fatalf("the helper did not start its child:\n%s\n%s", out, stderr.String())
	}
	deadline := time.Now().Add(10 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatalf("the child %d outlived its test process", pid)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// processAlive reports whether pid runs: a zombie, which no reaper has
// collected yet, has ended.
func processAlive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return true
	}
	return s[i+2] != 'Z'
}
