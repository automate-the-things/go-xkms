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

//go:build !noui

package web

import (
	"io/fs"
	"strings"
	"testing"
)

// TestAssetsCarryTPMPolicyGates checks the embedded bundle was rebuilt from the
// current TPM policies view (permission gates and the policy detail dialog's empty state, text only that view carries).
func TestAssetsCarryTPMPolicyGates(t *testing.T) {
	assets, ok := Assets()
	if !ok {
		t.Fatal("Assets() reported no embedded console")
	}
	js := bundleJS(t, assets)
	for _, marker := range []string{"tpm-deny-", "Ask an administrator for the tpm_policy:", "No keys or sealed objects use this policy yet"} {
		if !strings.Contains(js, marker) {
			t.Errorf("embedded console bundle lacks %q: refresh web/dist from "+ConsoleRepository, marker)
		}
	}
}

// bundleJS returns the concatenated JavaScript under assets/ of an embedded console.
func bundleJS(t *testing.T, assets fs.FS) string {
	t.Helper()
	entries, err := fs.ReadDir(assets, "assets")
	if err != nil {
		t.Fatalf("read assets: %v", err)
	}
	var b strings.Builder
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".js") {
			continue
		}
		data, err := fs.ReadFile(assets, "assets/"+e.Name())
		if err != nil {
			t.Fatalf("read %s: %v", e.Name(), err)
		}
		b.Write(data)
	}
	if b.Len() == 0 {
		t.Fatal("embedded console has no JavaScript under assets/")
	}
	return b.String()
}
