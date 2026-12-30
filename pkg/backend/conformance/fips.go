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
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// The suite has its own code to leave FIPS mode and does not share that of
// pkg/testing/fipstest: only tests and other test helpers may import that
// package, and this one is neither. It is a package the backends of other
// modules run, so it stands on its own.

// moduleRefusal is the phrase in every refusal the Go Cryptographic Module
// returns under GODEBUG=fips140=only, as in "crypto/ecdh: use of X25519 is not
// allowed in FIPS 140-only mode". The standard library exports no sentinel.
const moduleRefusal = "not allowed in FIPS 140-only mode"

// isModuleRefusal reports whether err is the refusal of a non-approved
// algorithm by the Go Cryptographic Module. No error is not a refusal.
func isModuleRefusal(err error) bool {
	return err != nil && strings.Contains(err.Error(), moduleRefusal)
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
