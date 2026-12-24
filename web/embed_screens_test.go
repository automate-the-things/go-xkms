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

// TestEmbeddedConsoleServesSignInScreens checks the committed bundle carries
// the dedicated sign-in and registration screens, not the old shared panels.
func TestEmbeddedConsoleServesSignInScreens(t *testing.T) {
	assets, ok := Assets()
	if !ok {
		t.Fatal("Assets() reported no embedded console")
	}
	js := embeddedJS(t, assets)
	for _, want := range []string{"Sign in to xKMS Console", "Checking sign-in options"} {
		if !strings.Contains(js, want) {
			t.Errorf("embedded bundle lacks %q: refresh web/dist from "+ConsoleRepository, want)
		}
	}
	for _, old := range []string{"Authenticate with passkey", "No passkey yet? Enroll one"} {
		if strings.Contains(js, old) {
			t.Errorf("embedded bundle still carries the old screen text %q", old)
		}
	}
}

func embeddedJS(t *testing.T, assets fs.FS) string {
	t.Helper()
	matches, err := fs.Glob(assets, "assets/*.js")
	if err != nil || len(matches) == 0 {
		t.Fatalf("no embedded JavaScript bundle: %v", err)
	}
	var b strings.Builder
	for _, m := range matches {
		data, err := fs.ReadFile(assets, m)
		if err != nil {
			t.Fatalf("read %s: %v", m, err)
		}
		b.Write(data)
	}
	return b.String()
}
