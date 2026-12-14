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

package frontend

import (
	"io/fs"
	"strings"
	"testing"
)

// TestAssetsCarryTPMPolicyGates checks the desktop bundle was rebuilt from the
// current TPM policies view (permission gates and the policy detail dialog's empty state, text only that view carries).
func TestAssetsCarryTPMPolicyGates(t *testing.T) {
	entries, err := fs.ReadDir(Assets, "dist/assets")
	if err != nil {
		t.Fatalf("read dist/assets: %v", err)
	}
	var b strings.Builder
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".js") {
			continue
		}
		data, err := fs.ReadFile(Assets, "dist/assets/"+e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		b.Write(data)
	}
	js := b.String()
	if js == "" {
		t.Fatal("desktop bundle has no JavaScript under dist/assets/")
	}
	for _, marker := range []string{"tpm-deny-", "Ask an administrator for the tpm_policy:", "No keys or sealed objects use this policy yet"} {
		if !strings.Contains(js, marker) {
			t.Errorf("desktop bundle lacks %q: rebuild it with make build-web", marker)
		}
	}
}
