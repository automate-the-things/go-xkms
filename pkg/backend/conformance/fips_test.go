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
	"crypto/aes"
	"crypto/cipher"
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

	"golang.org/x/crypto/chacha20poly1305"

	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// emptyJoin is a joined error without branches, whose message is text.
type emptyJoin struct{ text string }

func (e emptyJoin) Error() string { return e.text }
func (emptyJoin) Unwrap() []error { return nil }

func TestIsModuleRefusal(t *testing.T) {
	const (
		chacha  = string(types.SymmetricChaCha20Poly1305)
		xchacha = string(types.SymmetricXChaCha20Poly1305)
	)
	x25519Refusal := errors.New("crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode")
	chachaRefusal := errors.New("chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode")
	sha1Refusal := errors.New("crypto/sha1: use of SHA-1 is not allowed in FIPS 140-only mode")
	gcmRefusal := errors.New("crypto/cipher: use of GCM with arbitrary IVs is not allowed in FIPS 140-only mode, use NewGCMWithRandomNonce")
	other := errors.New("connection refused")
	for _, tc := range []struct {
		name  string
		shape string
		err   error
		want  bool
	}{
		{"no error", x25519Name, nil, false},
		{"unrelated error", x25519Name, other, false},
		{"X25519", x25519Name, x25519Refusal, true},
		{"ChaCha20-Poly1305", chacha, chachaRefusal, true},
		{"XChaCha20-Poly1305", xchacha, chachaRefusal, true},
		{"wrapped", x25519Name, fmt.Errorf("generate the key: %w", x25519Refusal), true},
		{"joined", x25519Name, fmt.Errorf("generate: %w", errors.Join(other, fmt.Errorf("the key: %w", x25519Refusal))), false},
		{"joined with itself", x25519Name, errors.Join(x25519Refusal, fmt.Errorf("the key: %w", x25519Refusal)), true},
		{"joined with itself, wrapped", x25519Name, fmt.Errorf("generate: %w", errors.Join(x25519Refusal, x25519Refusal)), true},
		{"joined with GCM", x25519Name, errors.Join(x25519Refusal, gcmRefusal), false},
		{"joined with GCM, wrapped", x25519Name, fmt.Errorf("generate: %w", errors.Join(x25519Refusal, gcmRefusal)), false},
		{"empty join", x25519Name, emptyJoin{x25519Refusal.Error()}, false},
		{"quoted without being wrapped", x25519Name, fmt.Errorf("generate the key: %v", x25519Refusal), false},
		{"SHA-1 for X25519", x25519Name, sha1Refusal, false},
		{"GCM for X25519", x25519Name, gcmRefusal, false},
		{"ChaCha20-Poly1305 for X25519", x25519Name, chachaRefusal, false},
		{"SHA-1 for ChaCha20-Poly1305", chacha, sha1Refusal, false},
		{"wrapped GCM for ChaCha20-Poly1305", chacha, fmt.Errorf("wrap the key: %w", gcmRefusal), false},
		{"joined X25519 for ChaCha20-Poly1305", chacha, errors.Join(other, x25519Refusal), false},
		{"approved shape", "ECDSA-P-256", x25519Refusal, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := isModuleRefusal(tc.shape, tc.err); got != tc.want {
				t.Fatalf("isModuleRefusal(%s, %v) = %v, want %v", tc.shape, tc.err, got, tc.want)
			}
		})
	}
}

// TestIsModuleRefusal_Live holds isModuleRefusal to what the module really
// answers, for each non-approved shape and for an algorithm the suite did not
// ask for, in the mode this process runs in.
func TestIsModuleRefusal_Live(t *testing.T) {
	key := make([]byte, chacha20poly1305.KeySize)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	_, x25519Err := ecdh.X25519().GenerateKey(rand.Reader)
	_, chachaErr := chacha20poly1305.New(key)
	_, xchachaErr := chacha20poly1305.NewX(key)
	_, gcmErr := cipher.NewGCM(block)
	if (gcmErr != nil) != fips140.Enforced() {
		t.Fatalf("cipher.NewGCM: got %v with fips140=only enforced = %v", gcmErr, fips140.Enforced())
	}
	answers := map[string]error{
		x25519Name:                               x25519Err,
		string(types.SymmetricChaCha20Poly1305):  chachaErr,
		string(types.SymmetricXChaCha20Poly1305): xchachaErr,
	}
	for name := range nonApproved {
		if got := isModuleRefusal(name, answers[name]); got != fips140.Enforced() {
			t.Errorf("isModuleRefusal(%s, %v) = %v with fips140=only enforced = %v", name, answers[name], got, fips140.Enforced())
		}
		if isModuleRefusal(name, gcmErr) {
			t.Errorf("isModuleRefusal(%s, %v) = true for the refusal of GCM", name, gcmErr)
		}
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
