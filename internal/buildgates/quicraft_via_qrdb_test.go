package buildgates

import (
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// quicraftModulePath is the consensus library go-qrdb builds on. go-xkms
// reaches it only through the go-qrdb SDK (docs/SPEC.md), so no go-xkms
// package names it and no go-xkms module requires it directly.
const quicraftModulePath = "github.com/jeremyhahn/go-quicraft"

// minQuicraftBoundaryGoFiles guards against a wrong repository root: the
// walk must see a real tree before an empty problem list means anything.
const minQuicraftBoundaryGoFiles = 500

// TestNoPackageImportsQuicraft: no .go file in go-xkms or its nested modules
// imports go-quicraft. The embedded storage adapter in pkg/storage/qrdb once
// imported its state-machine package to name Entry and Result in an Update
// signature; it now takes those types from the go-qrdb SDK's KVStateMachine.
func TestNoPackageImportsQuicraft(t *testing.T) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}

	var problems []string
	parsed := 0
	fset := token.NewFileSet()
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return relErr
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "." {
				return nil
			}
			switch d.Name() {
			case ".git", "node_modules", "vendor":
				return filepath.SkipDir
			}
			if _, statErr := os.Stat(filepath.Join(path, "go.mod")); statErr == nil && !goXKMSNestedModules[rel] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(d.Name(), ".go") {
			return nil
		}
		file, parseErr := parser.ParseFile(fset, path, nil, parser.ImportsOnly)
		if parseErr != nil {
			return parseErr
		}
		parsed++
		for _, spec := range file.Imports {
			importPath, unquoteErr := strconv.Unquote(spec.Path.Value)
			if unquoteErr != nil {
				return unquoteErr
			}
			if importPath == quicraftModulePath || strings.HasPrefix(importPath, quicraftModulePath+"/") {
				problems = append(problems, rel+": "+importPath)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}
	if parsed < minQuicraftBoundaryGoFiles {
		t.Fatalf("parsed %d .go files under %s, want at least %d: wrong repository root?", parsed, root, minQuicraftBoundaryGoFiles)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		t.Fatalf("go-xkms reaches go-quicraft only through the go-qrdb SDK; these files import it directly:\n%s", strings.Join(problems, "\n"))
	}
}

// TestQuicraftRequiredOnlyIndirectly: every go-xkms module that lists
// go-quicraft in go.mod lists it as // indirect, so no module promotes the
// consensus library to a direct requirement.
func TestQuicraftRequiredOnlyIndirectly(t *testing.T) {
	for _, rel := range inhouseModFiles {
		f := parseModFile(t, rel)
		for _, req := range f.Require {
			if req.Mod.Path == quicraftModulePath && !req.Indirect {
				t.Errorf("%s requires %s %s directly; go-xkms reaches it only through the go-qrdb SDK", rel, req.Mod.Path, req.Mod.Version)
			}
		}
	}
}
