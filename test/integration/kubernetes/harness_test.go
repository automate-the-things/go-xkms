//go:build integration && kubernetes

package kubernetes

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestVersions_PinnedAndSupported holds versions.go to its contract: every
// image is pinned by digest, no minor is below LowestMinor, and each minor
// appears once.
func TestVersions_PinnedAndSupported(t *testing.T) {
	if len(SupportedMinors) == 0 {
		t.Fatal("SupportedMinors is empty")
	}
	seen := map[string]bool{}
	for _, m := range SupportedMinors {
		if seen[m.Name] {
			t.Errorf("minor %s listed twice", m.Name)
		}
		seen[m.Name] = true
		if minorLess(m.Name, LowestMinor) {
			t.Errorf("minor %s is below the lowest supported minor %s", m.Name, LowestMinor)
		}
		for _, img := range []string{m.APIServerImage, m.EtcdImage} {
			if !pinnedByDigest(img) {
				t.Errorf("minor %s: image %q is not pinned by a sha256 digest", m.Name, img)
			}
		}
		if !strings.Contains(m.APIServerImage, ":v"+m.Name+".") {
			t.Errorf("minor %s: API server image %q is of another minor", m.Name, m.APIServerImage)
		}
	}
}

// TestHarness_APIServerReady starts a stock API server of each supported
// minor against its own etcd, waits until it reports ready, checks that it
// serves the minor asked for and that the harness's client certificate is
// authorized, then stops it and checks that nothing is left running.
func TestHarness_APIServerReady(t *testing.T) {
	for _, m := range SupportedMinors {
		t.Run(m.Name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()

			h, err := Start(ctx, t, Config{Minor: m})
			if err != nil {
				t.Fatalf("start API server %s: %v", m.Name, err)
			}
			stopped := false
			t.Cleanup(func() {
				if !stopped {
					_ = h.Stop(context.Background())
				}
			})

			if err := h.WaitReady(ctx); err != nil {
				t.Fatalf("API server %s not ready: %v\n%s", m.Name, err, h.Logs(context.Background()))
			}

			v, err := h.Version(ctx)
			if err != nil {
				t.Fatalf("version: %v", err)
			}
			if !strings.HasPrefix(v, "v"+m.Name+".") {
				t.Fatalf("API server reports %s, want minor %s", v, m.Name)
			}

			if err := h.CheckAdmin(ctx); err != nil {
				t.Fatalf("admin client: %v", err)
			}

			stopped = true
			if err := h.Stop(ctx); err != nil {
				t.Fatalf("stop: %v", err)
			}
			if running := h.Running(ctx); len(running) != 0 {
				t.Fatalf("containers still present after Stop: %v", running)
			}
			gone, cancelGone := context.WithTimeout(ctx, 3*time.Second)
			defer cancelGone()
			if err := h.WaitReady(gone); err == nil {
				t.Fatal("API server still answers after Stop")
			}
		})
	}
}

// TestHarness_RunScopedOwnership holds that every container a harness starts
// is named under its run and labelled with it: the CI stale-stack reaper
// removes only names under the CI prefix, so a container named outside the
// run outlives a job that died before its cleanup.
func TestHarness_RunScopedOwnership(t *testing.T) {
	t.Setenv(RunEnv, "go-xkms-ci-7-1-10")
	run, err := runScope()
	if err != nil {
		t.Fatalf("runScope: %v", err)
	}
	if run != "go-xkms-ci-7-1-10" {
		t.Fatalf("runScope = %q, want %s's value", run, RunEnv)
	}
	etcd, api := containerNames(run, "abcd1234")
	for _, name := range []string{etcd, api} {
		if !strings.HasPrefix(name, "go-xkms-ci-") || !strings.HasPrefix(name, run+"-") || !strings.HasSuffix(name, "-abcd1234") {
			t.Errorf("container %q is not named under run %s with id abcd1234", name, run)
		}
	}
	if etcd == api {
		t.Errorf("etcd and API server share the name %q", etcd)
	}
	labels := strings.Join(ownerLabels(run, "abcd1234"), " ")
	for _, want := range []string{harnessLabel + "=abcd1234", harnessRunLabel + "=" + run} {
		if !strings.Contains(labels, "--label "+want) {
			t.Errorf("owner labels %q lack %s", labels, want)
		}
	}

	t.Setenv(RunEnv, "")
	if run, err := runScope(); err != nil || run != defaultRun {
		t.Errorf("runScope with %s unset = %q, %v; want %s", RunEnv, run, err, defaultRun)
	}
	t.Setenv(RunEnv, "go-xkms-ci-1;rm")
	if _, err := runScope(); err == nil {
		t.Errorf("runScope accepted %s=%q", RunEnv, "go-xkms-ci-1;rm")
	}
}

// TestHarness_RunLabelIsTheMakefiles holds that the run label the harness
// puts on its containers is the one the Makefile's cleanup (clean-test-containers
// and integration-test-kubernetes) removes them by: a container labelled
// otherwise outlives a timed-out or cancelled run.
func TestHarness_RunLabelIsTheMakefiles(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "Makefile"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "\nKUBERNETES_HARNESS_RUN_LABEL := " + harnessRunLabel + "\n"; !strings.Contains(string(b), want) {
		t.Errorf("Makefile does not set KUBERNETES_HARNESS_RUN_LABEL to the harness's run label %s", harnessRunLabel)
	}
}

// TestFreePorts_ParallelHarnessesNeverShare holds that two harnesses started
// in parallel are never handed the same loopback port, even when the kernel
// reports one port free twice: the containers bind it only after the probe
// listener closes, so the second harness's etcd or API server would fail to
// listen, or the first's client would reach the second's server.
func TestFreePorts_ParallelHarnessesNeverShare(t *testing.T) {
	probes := []int{41001, 41002, 41003, 41001, 41002, 41003, 41004, 41005, 41006}
	orig := probePort
	t.Cleanup(func() { probePort = orig })
	next := 0
	probePort = func() (int, error) {
		p := probes[next%len(probes)]
		next++
		return p, nil
	}

	first, err := freePorts(3)
	if err != nil {
		t.Fatalf("first harness: %v", err)
	}
	t.Cleanup(func() { releasePorts(first) })
	second, err := freePorts(3)
	if err != nil {
		t.Fatalf("second harness: %v", err)
	}
	t.Cleanup(func() { releasePorts(second) })

	seen := map[int]bool{}
	for _, p := range append(append([]int{}, first...), second...) {
		if seen[p] {
			t.Fatalf("port %d handed to two live harnesses: %v and %v", p, first, second)
		}
		seen[p] = true
	}

	// Released ports are handed out again.
	releasePorts(first)
	next = 0
	third, err := freePorts(3)
	if err != nil {
		t.Fatalf("third harness after the first released: %v", err)
	}
	releasePorts(third)
	if third[0] != first[0] {
		t.Errorf("third harness got %v, want the released %v", third, first)
	}
}


// TestProbePort_OutsideEphemeralRange holds that a probed port lies below the
// kernel's ephemeral range: between the probe and the containers' bind, the
// kernel hands ephemeral ports to other sockets of the namespace (a plugin
// connection, an image pull), so a port inside the range could be taken.
func TestProbePort_OutsideEphemeralRange(t *testing.T) {
	lo, err := ephemeralLow()
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		p, err := probePort()
		if err != nil {
			t.Fatal(err)
		}
		if p < lowestPort || p >= lo {
			t.Fatalf("probePort returned %d, want a port in [%d, %d), below the ephemeral range", p, lowestPort, lo)
		}
	}
}
