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
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
)

var scriptSrc = regexp.MustCompile(`<script[^>]+src="(?:\./|/)?([^"]+\.js)"`)

// embeddedScript returns the entry script the embedded index.html loads.
func embeddedScript(t *testing.T, fsys fs.FS) string {
	t.Helper()
	index, err := fs.ReadFile(fsys, "index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	m := scriptSrc.FindSubmatch(index)
	if m == nil {
		t.Fatalf("embedded index.html loads no script")
	}
	js, err := fs.ReadFile(fsys, string(m[1]))
	if err != nil {
		t.Fatalf("read embedded %s: %v", m[1], err)
	}
	return string(js)
}

func TestEmbeddedBundleCarriesCAView(t *testing.T) {
	assets, ok := Assets()
	if !ok {
		t.Fatal("Assets reported no embedded UI")
	}
	js := embeddedScript(t, assets)
	for _, want := range []string{
		"ca-expiry",
		"Your role cannot revoke certificates",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("embedded bundle lacks %q: refresh web/dist from "+ConsoleRepository, want)
		}
	}
}

// TestEmbeddedBundleCarriesOverview pins that the shipped console carries the
// dashboard overview: xkmsd embeds web/dist as committed, so a stale bundle
// ships the old dashboard.
func TestEmbeddedBundleCarriesOverview(t *testing.T) {
	assets, ok := Assets()
	if !ok {
		t.Fatal("Assets reported no embedded UI")
	}
	js := embeddedScript(t, assets)
	for _, want := range []string{
		"Service health and what your role can manage",
		"overview-health-title",
	} {
		if !strings.Contains(js, want) {
			t.Errorf("embedded bundle lacks %q: refresh web/dist from "+ConsoleRepository, want)
		}
	}
}

// TestAssetsWithoutIndexReportsTheConsoleRepository pins the no-artifact
// path: a dist tree without index.html embeds no console, and the message
// xkmsd logs then names the repository the console is built in.
func TestAssetsWithoutIndexReportsTheConsoleRepository(t *testing.T) {
	empty := fstest.MapFS{"dist/assets/app.js": &fstest.MapFile{Data: []byte("x")}}
	if fsys, ok := assetsFrom(empty); ok || fsys != nil {
		t.Fatalf("assetsFrom(dist without index.html) = (%v, %v), want (nil, false)", fsys, ok)
	}
	full := fstest.MapFS{"dist/index.html": &fstest.MapFile{Data: []byte("<html>")}}
	if _, ok := assetsFrom(full); !ok {
		t.Fatal("assetsFrom(dist with index.html) reported no console")
	}
	if !strings.Contains(MissingBundleMessage, "https://github.com/automate-the-things/xkms-console") {
		t.Errorf("MissingBundleMessage does not name the console repository: %q", MissingBundleMessage)
	}
	if got := MissingBundle(); got != "" {
		t.Errorf("MissingBundle() = %q with the committed web/dist, want \"\"", got)
	}
}
