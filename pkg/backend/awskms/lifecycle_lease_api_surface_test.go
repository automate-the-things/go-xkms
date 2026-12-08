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

package awskms

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

// TestLifecycleLease_NoExportedSurface keeps the lifecycle lease an
// implementation detail: its sentinels and types are not part of the
// package's supported API.
func TestLifecycleLease_NoExportedSurface(t *testing.T) {
	const name = "lifecycle_lease.go"
	file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && d.Name.IsExported() {
				t.Errorf("%s exports func %s", name, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.IsExported() {
						t.Errorf("%s exports type %s", name, s.Name.Name)
					}
				case *ast.ValueSpec:
					for _, id := range s.Names {
						if id.IsExported() {
							t.Errorf("%s exports %s", name, id.Name)
						}
					}
				}
			}
		}
	}
}
