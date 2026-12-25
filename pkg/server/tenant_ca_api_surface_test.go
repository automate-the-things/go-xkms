package server

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestTenantLoginCA_NoExportedSurface keeps the tenant login CA provider
// inside the named seam: SPEC row qrdb-crypto-provider-seam names no
// go-xkms embedder option or error type, so its files export no top-level
// identifier from package server.
func TestTenantLoginCA_NoExportedSurface(t *testing.T) {
	fset := token.NewFileSet()
	for _, name := range []string{"tenant_ca_keyprovider.go", "tenant_ca_provisioning.go"} {
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		require.NoError(t, err)
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					require.False(t, d.Name.IsExported(), "%s exports func %s", name, d.Name.Name)
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						require.False(t, s.Name.IsExported(), "%s exports type %s", name, s.Name.Name)
					case *ast.ValueSpec:
						for _, id := range s.Names {
							require.False(t, id.IsExported(), "%s exports %s", name, id.Name)
						}
					}
				}
			}
		}
	}
}
