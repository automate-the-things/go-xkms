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

package client

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestQuickStart_ProtectsTheListenerKey proves the quick start of the package
// documentation creates the listener key with the software keystore password
// of the CA's issuing identity, the one Serve opens it with, and clears its
// copy of the password after that.
func TestQuickStart_ProtectsTheListenerKey(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "doc.go", nil, parser.ParseComments)
	require.NoError(t, err)
	_, steps, found := strings.Cut(file.Doc.Text(), "\tctx, cancel :=")
	require.True(t, found, "the quick start has no first step")
	steps, _, found = strings.Cut(steps, "\n# ")
	require.True(t, found, "the quick start has no end")
	fset := token.NewFileSet()
	code, err := parser.ParseFile(fset, "quickstart.go", "package main\nfunc main() {\nctx, cancel :="+steps+"\n}", 0)
	require.NoError(t, err, "the quick start is not Go code")

	var password string
	var issued, cleared token.Pos
	calls := map[string]string{}
	ast.Inspect(code, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.CallExpr:
			call := types.ExprString(n.Fun)
			switch {
			case strings.HasSuffix(call, ".IssueCertificate"):
				issued = n.End()
			case password != "" && call == password+".Clear":
				cleared = n.Pos()
			case call == "types.NewPasswordFromSecretValue" && len(n.Args) == 2:
				calls[call] = types.ExprString(n.Args[1])
			}
		case *ast.KeyValueExpr:
			if types.ExprString(n.Key) == "Password" {
				password = types.ExprString(n.Value)
			}
		}
		return true
	})
	require.NotEmpty(t, password, "the listener key is created without a password")
	assert.Equal(t, "keystores.Software.Password", calls["types.NewPasswordFromSecretValue"])
	assert.Greater(t, cleared, issued, "the copy of the password is not cleared once the key exists")
}
