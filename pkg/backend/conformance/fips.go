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
	"errors"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The suite has its own code to leave FIPS mode and does not share that of
// pkg/testing/fipstest: only tests and other test helpers may import that
// package, and this one is neither. It is a package the backends of other
// modules run, so it stands on its own.

// nonApproved maps each shape whose algorithm the Go Cryptographic Module does
// not approve to the text of the error that refuses it under
// GODEBUG=fips140=only: crypto/ecdh for X25519, and
// golang.org/x/crypto/chacha20poly1305 for both ChaCha20-Poly1305 variants,
// which share one text. Neither package exports a sentinel. The whole text is
// compared, because the refusals of SHA-1 and of GCM under a caller's nonce
// share its last words.
var nonApproved = map[string]string{
	x25519Name:                               "crypto/ecdh: use of X25519 is not allowed in FIPS 140-only mode",
	string(types.SymmetricChaCha20Poly1305):  "chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode",
	string(types.SymmetricXChaCha20Poly1305): "chacha20poly1305: use of ChaCha20Poly1305 is not allowed in FIPS 140-only mode",
}

// isModuleRefusal reports whether err is, or wraps, the refusal of the
// algorithm of the shape called name by the Go Cryptographic Module. The
// refusal of another algorithm is not one, and neither is no error.
func isModuleRefusal(name string, err error) bool {
	refusal, ok := nonApproved[name]
	return ok && chainHolds(err, refusal)
}

// chainHolds reports whether err, or an error it wraps, has exactly text as
// its message. Every branch of a joined error must hold it, so that a refusal
// does not hide another failure; an empty join holds nothing.
func chainHolds(err error, text string) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			branches := joined.Unwrap()
			return len(branches) > 0 &&
				!slices.ContainsFunc(branches, func(e error) bool { return !chainHolds(e, text) })
		}
		if err.Error() == text {
			return true
		}
	}
	return false
}

// rerunOutsideFIPS runs the case t again from the test binary at binary, in a
// child process under GODEBUG=fips140=off. It fails t with the child's output
// unless the child ran that case and passed.
func rerunOutsideFIPS(t testing.TB, binary string) {
	t.Helper()
	// -test.run matches level by level, so each level is anchored: the child
	// runs this case and its parents, and nothing else.
	run := "^" + strings.ReplaceAll(regexp.QuoteMeta(t.Name()), "/", "$/^") + "$"
	cmd := exec.Command(binary, "-test.run="+run, "-test.count=1", "-test.v")
	cmd.Env = outsideFIPSEnv(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%s under GODEBUG=fips140=off failed: %v\n%s", t.Name(), err, out)
		return
	}
	if !strings.Contains(string(out), "--- PASS: "+t.Name()+" ") {
		t.Fatalf("%s did not run under GODEBUG=fips140=off:\n%s", t.Name(), out)
	}
}

// outsideFIPSEnv returns environ with fips140=off as its only GODEBUG value.
func outsideFIPSEnv(environ []string) []string {
	env := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if !strings.HasPrefix(kv, "GODEBUG=") {
			env = append(env, kv)
		}
	}
	return append(env, "GODEBUG=fips140=off")
}
