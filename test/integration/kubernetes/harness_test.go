//go:build integration && kubernetes

package kubernetes

import (
	"context"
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
