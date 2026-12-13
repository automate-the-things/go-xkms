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
	"bytes"
	"io/fs"
	"os"
	"sort"
	"testing"
)

// TestAssetsMatchAppBuild checks the desktop console embeds exactly the
// console that web/app builds: every file under web/app/dist is embedded byte
// for byte, and the embed root carries nothing else. A web/app rebuild that
// was not staged (make build-web) leaves the desktop on an older bundle and
// fails here.
func TestAssetsMatchAppBuild(t *testing.T) {
	assets, err := fs.Sub(Assets, "dist")
	if err != nil {
		t.Fatalf("embedded dist: %v", err)
	}
	app := os.DirFS("../../app/dist")
	if _, err := fs.Stat(app, "index.html"); err != nil {
		t.Fatalf("web/app build: %v", err)
	}
	want := treeFiles(t, app)
	got := treeFiles(t, assets)
	for _, name := range sortedKeys(want) {
		data, ok := got[name]
		switch {
		case !ok:
			t.Errorf("desktop console lacks %s from web/app/dist: stage it with make build-web", name)
		case !bytes.Equal(data, want[name]):
			t.Errorf("desktop %s differs from web/app/dist: stage it with make build-web", name)
		}
	}
	for _, name := range sortedKeys(got) {
		if _, ok := want[name]; !ok {
			t.Errorf("desktop console carries %s, which web/app/dist lacks: stage it with make build-web", name)
		}
	}
}

// treeFiles reads every regular file of fsys, keyed by its slash path.
func treeFiles(t *testing.T, fsys fs.FS) map[string][]byte {
	t.Helper()
	files := map[string][]byte{}
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		files[name] = data
		return nil
	})
	if err != nil {
		t.Fatalf("walk console tree: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("console tree has no files")
	}
	return files
}

func sortedKeys(m map[string][]byte) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
