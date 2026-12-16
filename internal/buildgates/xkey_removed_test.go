package buildgates

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/modfile"
)

// xkeyModule is the module path xkey had while it lived in this repository.
const xkeyModule = "github.com/jeremyhahn/go-xkms/xkey"

// TestXkeyRemoved: xkey lives in its own repository,
// automate-the-things/go-xkey. No xkey/ path may come back at the root, and
// no go.mod in the tree may name the old module.
func TestXkeyRemoved(t *testing.T) {
	if _, err := os.Lstat(filepath.Join(repoRoot, "xkey")); err == nil {
		t.Errorf("xkey/ exists at the repository root: xkey lives in https://github.com/automate-the-things/go-xkey, change it there")
	} else if !os.IsNotExist(err) {
		t.Fatalf("stat xkey: %v", err)
	}
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if d.Name() != "go.mod" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		mod, err := modfile.ParseLax(path, data, nil)
		if err != nil {
			return err
		}
		if mod.Module != nil && strings.TrimSpace(mod.Module.Mod.Path) == xkeyModule {
			rel, _ := filepath.Rel(repoRoot, path)
			t.Errorf("%s names module %s: xkey lives in https://github.com/automate-the-things/go-xkey, change it there", filepath.ToSlash(rel), xkeyModule)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk the tree: %v", err)
	}
}
