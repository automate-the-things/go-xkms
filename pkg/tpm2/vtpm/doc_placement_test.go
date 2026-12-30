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

package vtpm

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDocComments_SitOnTheDeclarationTheyName proves every doc comment of
// the package's own code begins with the name of the declaration it is
// attached to: a block that names another declaration was misplaced, and
// leaves the one it documents undocumented.
func TestDocComments_SitOnTheDeclarationTheyName(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	fset := token.NewFileSet()
	checked := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, path, nil, parser.ParseComments)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			name, doc := declDoc(decl)
			if doc == nil || name == "" || name == "_" {
				continue
			}
			checked++
			first, _, _ := strings.Cut(strings.TrimSpace(doc.Text()), " ")
			assert.Equal(t, name, strings.TrimRight(first, ",:"),
				"%s: the doc comment above %s names another declaration", fset.Position(decl.Pos()), name)
		}
	}
	assert.NotZero(t, checked)
}

// declDoc returns the name and doc comment of a function, or of a
// declaration of a single type, constant or variable; a grouped
// declaration's doc covers the group and names none of it. A blank
// identifier's doc (a compile-time assertion) names nothing either.
func declDoc(decl ast.Decl) (string, *ast.CommentGroup) {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return d.Name.Name, d.Doc
	case *ast.GenDecl:
		if d.Lparen.IsValid() || len(d.Specs) != 1 {
			return "", nil
		}
		switch s := d.Specs[0].(type) {
		case *ast.TypeSpec:
			return s.Name.Name, d.Doc
		case *ast.ValueSpec:
			return s.Names[0].Name, d.Doc
		}
	}
	return "", nil
}
