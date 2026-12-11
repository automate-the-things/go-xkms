package auth

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// goQRDBReExportedResources lists the pkg/auth Resource* constants whose
// whole family go-qrdb's SDK re-exports as qrdbsdk.Permission* constants
// (docs/plans/2610.md). No production gate may name them: each gate names
// go-qrdb's permission instead, so the pair is go-qrdb's and cannot drift.
// A family joins this list in the slice that moves its last gate.
var goQRDBReExportedResources = []string{
	"ResourcePasswords",
}

// TestVocabulary_NoResourceGoQRDBReExports walks the module's production Go
// files outside pkg/auth and fails on any selector naming a Resource* this
// package keeps only until go-qrdb's own constant replaces every gate.
func TestVocabulary_NoResourceGoQRDBReExports(t *testing.T) {
	root := moduleRoot(t)
	var offenders []string
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		base := filepath.Join(root, dir)
		if _, err := os.Stat(base); err != nil {
			continue
		}
		err := filepath.WalkDir(base, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				switch d.Name() {
				case "testdata", "vendor", "node_modules":
					return filepath.SkipDir
				}
				if path == filepath.Join(root, "pkg", "auth") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			offenders = append(offenders, reExportedResourceUses(t, root, path)...)
			return nil
		})
		require.NoError(t, err)
	}
	require.Empty(t, offenders, "these gates name a pkg/auth Resource* that go-qrdb re-exports; name the qrdbsdk.Permission* constant")
}

// reExportedResourceUses returns "file:line Name" for each selector in path
// naming one of goQRDBReExportedResources.
func reExportedResourceUses(t *testing.T, root, path string) []string {
	t.Helper()
	src, err := os.ReadFile(path)
	require.NoError(t, err)
	mentions := false
	for _, name := range goQRDBReExportedResources {
		if bytes.Contains(src, []byte(name)) {
			mentions = true
			break
		}
	}
	if !mentions {
		return nil
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	require.NoError(t, err)
	var uses []string
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if _, ok := sel.X.(*ast.Ident); !ok {
			return true
		}
		for _, name := range goQRDBReExportedResources {
			if sel.Sel.Name == name {
				rel, _ := filepath.Rel(root, path)
				uses = append(uses, rel+":"+strconv.Itoa(fset.Position(sel.Pos()).Line)+" "+name)
			}
		}
		return true
	})
	return uses
}

// moduleRoot walks up from the package directory to the go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	require.NoError(t, err)
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		require.NotEqual(t, dir, parent, "no go.mod above the test directory")
		dir = parent
	}
}
