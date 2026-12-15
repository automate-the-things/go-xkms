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
	"os"
	"regexp"
	"strings"
	"testing"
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
			t.Errorf("embedded bundle lacks %q: rebuild with make build-web", want)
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
			t.Errorf("embedded bundle lacks %q: rebuild with make build-web", want)
		}
	}
}

func TestDesktopBundleMatchesDaemonBundle(t *testing.T) {
	daemon, err := os.ReadFile("dist/index.html")
	if err != nil {
		t.Fatalf("read daemon index.html: %v", err)
	}
	desktop, err := os.ReadFile("desktop/frontend/dist/index.html")
	if err != nil {
		t.Fatalf("read desktop index.html: %v", err)
	}
	if string(daemon) != string(desktop) {
		t.Error("web/desktop/frontend/dist differs from web/dist: rebuild with make build-web")
	}
}
