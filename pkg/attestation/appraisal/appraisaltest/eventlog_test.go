package appraisaltest

import (
	"bytes"
	"crypto/sha256"
	"go/ast"
	"go/parser"
	"go/token"
	"sort"
	"strings"
	"testing"
)

// TestEventLogExportsOnlyTheFixtureSurface pins the exported names of the
// event-log fixtures: the SHA-384 log fixture, its event type and the
// SHA-256 extension wrapper. A general PCR extension helper stays private.
func TestEventLogExportsOnlyTheFixtureSurface(t *testing.T) {
	file, err := parser.ParseFile(token.NewFileSet(), "eventlog.go", nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var exported []string
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Recv == nil && ast.IsExported(d.Name.Name) {
				exported = append(exported, d.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch sp := spec.(type) {
				case *ast.TypeSpec:
					if ast.IsExported(sp.Name.Name) {
						exported = append(exported, sp.Name.Name)
					}
				case *ast.ValueSpec:
					for _, n := range sp.Names {
						if ast.IsExported(n.Name) {
							exported = append(exported, n.Name)
						}
					}
				}
			}
		}
	}
	sort.Strings(exported)
	want := "BootEventLog BootEventLogBank ExtendSHA256 LogEvent"
	if got := strings.Join(exported, " "); got != want {
		t.Fatalf("eventlog.go exports %q, want %q", got, want)
	}
}

func TestExtendSHA256MatchesPCRExtend(t *testing.T) {
	current := make([]byte, sha256.Size)
	digest := bytes.Repeat([]byte{0x42}, sha256.Size)
	want := sha256.Sum256(append(append([]byte{}, current...), digest...))
	if got := ExtendSHA256(current, digest); !bytes.Equal(got, want[:]) {
		t.Fatalf("ExtendSHA256 = %x, want %x", got, want)
	}
}
