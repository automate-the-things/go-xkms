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

package truststore

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The signed-list store adds no exported constant or variable: the
// trust-root-list-sync row names none (docs/SPEC.md), so the Source a
// list-carried root reports is the package's own value.
func TestRootListDAO_DeclaresNoExportedConstantOrVariable(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "rootlist_dao.go", nil, 0)
	require.NoError(t, err)
	var exported []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || (gen.Tok != token.CONST && gen.Tok != token.VAR) {
			continue
		}
		for _, spec := range gen.Specs {
			for _, name := range spec.(*ast.ValueSpec).Names {
				if name.IsExported() {
					exported = append(exported, name.Name)
				}
			}
		}
	}
	assert.Empty(t, exported, "rootlist_dao.go exports names no SPEC row lists")
}


// TestRootList_ExportsOnlyTheListRefusals: rootlist.go exports, of its
// errors, only the refusals of a list docs/SPEC.md trust-root-list-sync
// names (unsigned, another authority, older, and a list that does not
// parse); the refusal of an individual root change a list manages stays
// internal.
func TestRootList_ExportsOnlyTheListRefusals(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "rootlist.go", nil, 0)
	require.NoError(t, err)
	var exported []string
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			for _, name := range spec.(*ast.ValueSpec).Names {
				if name.IsExported() {
					exported = append(exported, name.Name)
				}
			}
		}
	}
	assert.ElementsMatch(t, []string{"ErrRootListUnsigned", "ErrRootListAuthority", "ErrRootListStale", "ErrRootListInvalid"}, exported)
}
