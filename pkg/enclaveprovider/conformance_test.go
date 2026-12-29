// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package enclaveprovider_test

import (
	"flag"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/enclaveprovidertest"
)

// noAsyncPreempt is the GODEBUG setting the conformance suite runs under.
const noAsyncPreempt = "asyncpreemptoff=1"

// TestConformance_SoftwareBackend runs go-enclave's provider conformance
// suite, in both modes, over the software backend. The other backends run the
// same suite from their own packages, beside the in-memory fixtures they
// already use.
//
// The suite runs in a child process with Go's asynchronous preemption off
// (#3537). The software backend decrypts in this process, and when the
// runtime's preemption signal lands while a block of the key is in a vector
// register, the kernel saves that register on the thread's signal stack,
// which the Go runtime allocates from its heap, beyond any wipe. The residue
// sweep then finds half of the key in [anon: Go: heap] after every copy the
// provider made was wiped (about one run in 700 under -race on a loaded
// host). With preemption signals off, the sweep still runs and still
// catches a copy the provider keeps; it no longer sees the kernel's.
// GODEBUG's asyncpreemptoff is read only at process start and is not a
// //go:debug setting, so it takes a process of its own.
func TestConformance_SoftwareBackend(t *testing.T) {
	if !asyncPreemptOff(os.Getenv("GODEBUG")) {
		runWithoutAsyncPreempt(t)
		return
	}
	backend, attrs := enclaveprovider.NewSoftwareSealer(t)
	enclaveprovidertest.Run(t, enclaveprovidertest.Backend{Sealer: backend, KeyAttributes: attrs})
}

// TestAsyncPreemptOff pins the GODEBUG parse the conformance test relies on
// to tell the child from the parent: the last asyncpreemptoff setting wins,
// as it does in the runtime.
func TestAsyncPreemptOff(t *testing.T) {
	cases := []struct {
		godebug string
		want    bool
	}{
		{"", false},
		{"asyncpreemptoff=0", false},
		{"madvdontneed=1", false},
		{noAsyncPreempt, true},
		{"madvdontneed=1," + noAsyncPreempt, true},
		{noAsyncPreempt + ",asyncpreemptoff=0", false},
		{"asyncpreemptoff=0," + noAsyncPreempt, true},
		{"asyncpreemptoff=10", false},
	}
	for _, c := range cases {
		if got := asyncPreemptOff(c.godebug); got != c.want {
			t.Errorf("asyncPreemptOff(%q) = %v, want %v", c.godebug, got, c.want)
		}
	}
}

// asyncPreemptOff reports whether godebug, a GODEBUG value, turns Go's
// asynchronous preemption off.
func asyncPreemptOff(godebug string) bool {
	off := false
	for _, setting := range strings.Split(godebug, ",") {
		if value, ok := strings.CutPrefix(setting, "asyncpreemptoff="); ok {
			off = value == "1"
		}
	}
	return off
}

// runWithoutAsyncPreempt re-runs the calling test in a child copy of this
// test binary with asynchronous preemption off and fails t if the child
// fails. A coverage run's counter directory is handed on, so the child's
// coverage merges into the parent's profile.
func runWithoutAsyncPreempt(t *testing.T) {
	t.Helper()
	bin, err := os.Executable()
	if err != nil {
		t.Fatalf("locate the test binary: %v", err)
	}
	args := []string{"-test.run=^" + t.Name() + "$", "-test.count=1", "-test.v"}
	for _, name := range []string{"test.gocoverdir", "test.timeout"} {
		if f := flag.Lookup(name); f != nil && f.Value.String() != "" {
			args = append(args, "-"+name+"="+f.Value.String())
		}
	}
	cmd := exec.CommandContext(t.Context(), bin, args...)
	godebug := noAsyncPreempt
	if current := os.Getenv("GODEBUG"); current != "" {
		godebug = current + "," + noAsyncPreempt
	}
	cmd.Env = append(os.Environ(), "GODEBUG="+godebug)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("conformance suite under GODEBUG=%s: %v\n%s", godebug, err, out)
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()) {
		t.Fatalf("conformance suite under GODEBUG=%s did not run %s:\n%s", godebug, t.Name(), out)
	}
}
