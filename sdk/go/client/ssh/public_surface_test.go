// public_surface_test.go — the context-bound server dial and the host-key
// pin-owner rule are shared with go-xkms's own packages (the tenancy client,
// the xkey CLI) but are not part of the SDK's public API: neither may be an
// exported function of this package.

package ssh

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

func TestPublicSurface_SharedHelpersStayUnexported(t *testing.T) {
	internalOnly := map[string]bool{
		"NewClientForServerContext": true,
		"ResolveHostKeyOwner":       true,
	}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil {
				continue
			}
			if internalOnly[fn.Name.Name] {
				t.Errorf("%s exports %s; keep it internal to go-xkms", name, fn.Name.Name)
			}
		}
	}
}
