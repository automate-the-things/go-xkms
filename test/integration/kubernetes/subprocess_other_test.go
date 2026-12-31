//go:build integration && kubernetes && !linux

package kubernetes

import "os/exec"

// startTied starts cmd; off Linux there is no parent-death signal, so the
// child is not tied to the test process (the acceptance runs on Linux). The
// returned channel receives cmd.Wait's result.
func startTied(cmd *exec.Cmd) (<-chan error, error) {
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done, nil
}
