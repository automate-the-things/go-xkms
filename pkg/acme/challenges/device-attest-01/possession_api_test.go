package deviceattest01

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"

	"github.com/stretchr/testify/require"
)

// The application-evidence check is internal to VerifyPossessionCSR: callers
// see a bad possession CSR, not a new exported sentinel. Its error stays
// unexported so the package API does not grow with it.
func TestPossessionEvidenceMismatch_is_not_exported(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "possession.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)

	declared := map[string]bool{}
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			for _, name := range spec.(*ast.ValueSpec).Names {
				declared[name.Name] = true
			}
		}
	}

	require.False(t, declared["ErrPossessionEvidenceMismatch"], "the evidence mismatch error must not be exported")
	require.True(t, declared["errPossessionEvidenceMismatch"], "the evidence mismatch error must be declared unexported in possession.go")
}
