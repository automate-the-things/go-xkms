// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package truststore

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// TestExports_NoPlatformRootSnapshotName pins that the platform root
// snapshot reader stays internal: the trust-root-list-sync row names no
// public operation for it, so the package exports no snapshot type or
// reader. Appraisal reaches it through pkg/internal/rootsnapshot.
func TestExports_NoPlatformRootSnapshotName(t *testing.T) {
	fset := token.NewFileSet()
	pkgs, err := parser.ParseDir(fset, ".", func(fi fs.FileInfo) bool {
		return !strings.HasSuffix(fi.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatalf("parse package: %v", err)
	}
	for _, pkg := range pkgs {
		for name, file := range pkg.Files {
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Name.IsExported() && strings.Contains(d.Name.Name, "Snapshot") {
						t.Errorf("%s exports %s", name, d.Name.Name)
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						switch sp := spec.(type) {
						case *ast.TypeSpec:
							if sp.Name.IsExported() && strings.Contains(sp.Name.Name, "Snapshot") {
								t.Errorf("%s exports type %s", name, sp.Name.Name)
							}
						case *ast.ValueSpec:
							for _, n := range sp.Names {
								if n.IsExported() && strings.Contains(n.Name, "Snapshot") {
									t.Errorf("%s exports %s", name, n.Name)
								}
							}
						}
					}
				}
			}
		}
	}
}
