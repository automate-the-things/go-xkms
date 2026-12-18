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

package xkms

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// appraisalImportPath is the package whose exported surface the SDK
// re-exports.
const appraisalImportPath = "github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"

// parseNonTestGoFiles parses the non-test .go files directly in dir.
func parseNonTestGoFiles(t *testing.T, fset *token.FileSet, dir string) []*ast.File {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	var files []*ast.File
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		t.Fatalf("no Go files in %s", dir)
	}
	return files
}

// A downstream host builds the Verifier from the SDK alone, so every exported
// top-level symbol of the appraisal package has an SDK alias, or a listed
// reason why it has none; a listed symbol has no alias.
func TestAttestationAppraisalExportsAreReexported(t *testing.T) {
	notReexported := map[string]string{
		"WithoutWithdrawn": "server-only: the appraisers of pkg/attestation share it, a host never calls it",
	}

	fset := token.NewFileSet()
	exported := map[string]bool{}
	for _, file := range parseNonTestGoFiles(t, fset, filepath.Join("..", "..", "pkg", "attestation", "appraisal")) {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					exported[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						if s.Name.IsExported() {
							exported[s.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, name := range s.Names {
							if name.IsExported() {
								exported[name.Name] = true
							}
						}
					}
				}
			}
		}
	}

	reexported := map[string]bool{}
	for _, file := range parseNonTestGoFiles(t, fset, ".") {
		local := ""
		for _, imp := range file.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			if err != nil || path != appraisalImportPath {
				continue
			}
			local = "appraisal"
			if imp.Name != nil {
				local = imp.Name.Name
			}
		}
		if local == "" {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			sel, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && x.Name == local {
				reexported[sel.Sel.Name] = true
			}
			return true
		})
	}

	var missing, aliased []string
	for name := range notReexported {
		if reexported[name] {
			aliased = append(aliased, name)
		}
	}
	sort.Strings(aliased)
	if len(aliased) > 0 {
		t.Errorf("appraisal symbols listed as not re-exported have an sdk/go alias:\n%s", strings.Join(aliased, "\n"))
	}
	for name := range exported {
		if reexported[name] {
			continue
		}
		if _, listed := notReexported[name]; listed {
			continue
		}
		missing = append(missing, name)
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("exported appraisal symbols with no sdk/go alias and no listed reason:\n%s", strings.Join(missing, "\n"))
	}
}
