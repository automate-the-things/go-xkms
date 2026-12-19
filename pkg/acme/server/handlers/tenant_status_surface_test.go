//go:build codec_json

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

package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// The tenant status gate is wiring, not a public API: no SPEC row lists a
// tenant status callback type or error, so tenant_status.go exports nothing.
func TestTenantStatus_ExportsNothing(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "tenant_status.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)
	var exported []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			switch sp := spec.(type) {
			case *ast.TypeSpec:
				if sp.Name.IsExported() {
					exported = append(exported, sp.Name.Name)
				}
			case *ast.ValueSpec:
				for _, n := range sp.Names {
					if n.IsExported() {
						exported = append(exported, n.Name)
					}
				}
			}
		}
	}
	require.Empty(t, exported, "tenant_status.go must not grow the exported surface")
}
