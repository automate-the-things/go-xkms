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

package conformance

import (
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// recordingTB stands for the case name and records what fails it.
type recordingTB struct {
	testing.TB
	name  string
	fatal string
}

func (r *recordingTB) Helper()      {}
func (r *recordingTB) Name() string { return r.name }
func (r *recordingTB) Fatalf(format string, args ...any) {
	r.fatal = fmt.Sprintf(format, args...)
}

func TestIsModuleRefusal(t *testing.T) {
	refusal := errors.New("crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode")
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"no error", nil, false},
		{"unrelated error", errors.New("connection refused"), false},
		{"refusal", refusal, true},
		{"wrapped refusal", fmt.Errorf("generate the key: %w", refusal), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isModuleRefusal(tc.err); got != tc.want {
				t.Fatalf("isModuleRefusal(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}

// TestIsModuleRefusal_X25519 holds isModuleRefusal to what the module really
// answers in the mode this process runs in.
func TestIsModuleRefusal_X25519(t *testing.T) {
	_, err := ecdh.X25519().GenerateKey(rand.Reader)
	if got := isModuleRefusal(err); got != fips140.Enforced() {
		t.Fatalf("isModuleRefusal(%v) = %v with fips140=only enforced = %v", err, got, fips140.Enforced())
	}
}

// rerunChildEnv makes TestRerunOutsideFIPS_Child fail when it is set.
const rerunChildEnv = "XKMS_CONFORMANCE_RERUN_CHILD_FAILS"

const rerunChildFailure = "the child was told to fail"

// TestRerunOutsideFIPS_Child is the parent of the case that
// TestRerunOutsideFIPS runs again.
func TestRerunOutsideFIPS_Child(t *testing.T) {
	t.Run("case", func(t *testing.T) {
		if os.Getenv(rerunChildEnv) != "" {
			t.Fatalf("%s, GODEBUG=%s", rerunChildFailure, os.Getenv("GODEBUG"))
		}
	})
}

func TestRerunOutsideFIPS(t *testing.T) {
	const child = "TestRerunOutsideFIPS_Child/case"
	for _, tc := range []struct {
		name   string
		rerun  string // the case to run again
		binary string
		fails  bool // whether the child is told to fail
		want   []string
	}{
		{name: "child passes", rerun: child, binary: os.Args[0]},
		{name: "child fails", rerun: child, binary: os.Args[0], fails: true, want: []string{
			child + " under GODEBUG=fips140=off failed", rerunChildFailure + ", GODEBUG=fips140=off\n",
		}},
		{name: "child lacks the test", rerun: "TestNoSuchTest", binary: os.Args[0], want: []string{
			"TestNoSuchTest did not run under GODEBUG=fips140=off", "no tests to run",
		}},
		{name: "child lacks the case", rerun: "TestRerunOutsideFIPS_Child/other", binary: os.Args[0], want: []string{
			"TestRerunOutsideFIPS_Child/other did not run under GODEBUG=fips140=off",
		}},
		{name: "child does not start", rerun: child, binary: filepath.Join(t.TempDir(), "missing"), want: []string{
			child + " under GODEBUG=fips140=off failed",
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fails {
				t.Setenv(rerunChildEnv, "1")
			}
			tb := &recordingTB{TB: t, name: tc.rerun}
			rerunOutsideFIPS(tb, tc.binary)
			if len(tc.want) == 0 && tb.fatal != "" {
				t.Fatalf("the case failed: %s", tb.fatal)
			}
			for _, want := range tc.want {
				if !strings.Contains(tb.fatal, want) {
					t.Errorf("the case failed with %q, want %q in it", tb.fatal, want)
				}
			}
		})
	}
}

func TestOutsideFIPSEnv(t *testing.T) {
	got := outsideFIPSEnv([]string{"A=1", "GODEBUG=fips140=only,netdns=go", "B=2", "GODEBUG=http2debug=1"})
	if want := []string{"A=1", "B=2", "GODEBUG=fips140=off"}; !slices.Equal(got, want) {
		t.Fatalf("outsideFIPSEnv = %q, want %q", got, want)
	}
}
