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

package hsslms

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// TestFIPSMode_Refuses runs itself again with FIPS mode on, which is fixed when
// a process starts: neither entry point answers, and a key made without
// ParsePublicKey does not get past Verify.
func TestFIPSMode_Refuses(t *testing.T) {
	for _, godebug := range []string{"fips140=on", "fips140=only"} {
		t.Run(godebug, func(t *testing.T) {
			if os.Getenv("XKMS_FIPS_SUBPROCESS") == "1" {
				v := readVector(t, "rfc8554-test-case-1.txt")
				if _, err := ParsePublicKey(v.publicKey); !errors.Is(err, ErrFIPSMode) {
					t.Errorf("ParsePublicKey() error = %v, want ErrFIPSMode", err)
				}
				if err := Verify(&PublicKey{levels: 2}, v.message, v.signature); !errors.Is(err, ErrFIPSMode) {
					t.Errorf("Verify() error = %v, want ErrFIPSMode", err)
				}
				return
			}

			cmd := exec.Command(os.Args[0], "-test.run=^TestFIPSMode_Refuses$/^"+godebug+"$", "-test.v")
			cmd.Env = append(os.Environ(), "XKMS_FIPS_SUBPROCESS=1", "GODEBUG="+godebug)
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("subprocess failed: %v\n%s", err, out)
			}
			if !strings.Contains(string(out), "--- PASS: TestFIPSMode_Refuses/"+godebug) {
				t.Errorf("the subprocess did not run the test:\n%s", out)
			}
		})
	}
}
