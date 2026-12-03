package android

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// packageAPI parses the package's non-test files and returns its exported
// top-level identifiers and the exported fields of each exported struct.
func packageAPI(t *testing.T) (idents map[string]bool, fields map[string]map[string]bool) {
	t.Helper()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	fset := token.NewFileSet()
	var files []*ast.File
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, parseErr := parser.ParseFile(fset, name, nil, 0)
		if parseErr != nil {
			t.Fatalf("parse %s: %v", name, parseErr)
		}
		files = append(files, file)
	}
	if len(files) == 0 {
		t.Fatal("no package files found")
	}

	idents = map[string]bool{}
	fields = map[string]map[string]bool{}
	for _, file := range files {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil && d.Name.IsExported() {
					idents[d.Name.Name] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.ValueSpec:
						for _, n := range s.Names {
							if n.IsExported() {
								idents[n.Name] = true
							}
						}
					case *ast.TypeSpec:
						if !s.Name.IsExported() {
							continue
						}
						idents[s.Name.Name] = true
						st, isStruct := s.Type.(*ast.StructType)
						if !isStruct {
							continue
						}
						fs := map[string]bool{}
						for _, f := range st.Fields.List {
							for _, n := range f.Names {
								if n.IsExported() {
									fs[n.Name] = true
								}
							}
						}
						fields[s.Name.Name] = fs
					}
				}
			}
		}
	}
	return idents, fields
}

// TestAPISurface_UserAuth pins the phone-verify-user row's exported surface
// (docs/SPEC.md, row 1764): the parsed user-authentication tags on
// AuthorizationList, UserAuthBiometric and RequirePerUseUserAuth. Fixture
// encoding of those tags and the other userAuthType values stay unexported.
func TestAPISurface_UserAuth(t *testing.T) {
	idents, fields := packageAPI(t)

	for _, name := range []string{"UserAuthBiometric", "RequirePerUseUserAuth"} {
		if !idents[name] {
			t.Errorf("%s is not exported, want exported", name)
		}
	}
	for _, name := range []string{"UserAuthTypeNone", "UserAuthTypePassword", "UserAuthTypeFingerprint"} {
		if idents[name] {
			t.Errorf("%s is exported, want unexported", name)
		}
	}

	for _, name := range []string{
		"NoAuthRequired", "UserAuthType", "HasUserAuthType",
		"AuthTimeout", "HasAuthTimeout", "AllowWhileOnBody",
	} {
		if !fields["AuthorizationList"][name] {
			t.Errorf("AuthorizationList.%s is not exported, want exported", name)
		}
	}

	opts, ok := fields["AttestationExtensionOptions"]
	if !ok {
		t.Fatal("AttestationExtensionOptions not found")
	}
	for _, name := range []string{
		"NoAuthRequired", "SoftwareNoAuthRequired", "UserAuthType",
		"AuthTimeout", "HasAuthTimeout", "AllowWhileOnBody",
	} {
		if opts[name] {
			t.Errorf("AttestationExtensionOptions.%s is exported, want the user-auth encoding unexported", name)
		}
	}
}
