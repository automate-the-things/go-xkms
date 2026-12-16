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

package transport

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// TestAPISurface_NoAdminFieldRenames pins that the field renames between
// the SDK admin client's REST names and AdminService's message names stay
// internal to the gRPC and MCP transports (internal/adminfields): they are
// a wire detail, not part of the SDK's transport contract.
func TestAPISurface_NoAdminFieldRenames(t *testing.T) {
	internalOnly := map[string]bool{
		"IsRBACRPC":           true,
		"AdminRPCRequest":     true,
		"RenameAdminResponse": true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && internalOnly[fn.Name.Name] {
				t.Errorf("%s exports %s; it belongs in internal/adminfields", fset.Position(fn.Pos()), fn.Name.Name)
			}
		}
	}
}
