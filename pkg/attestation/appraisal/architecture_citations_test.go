// Copyright (c) 2026 Jeremy Hahn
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

package appraisal

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// repoRoot is the repository root relative to this package directory.
const repoRoot = "../../.."

// citedDecl names one top-level declaration (function, method, type, var or
// const) of a Go file, given relative to the repository root.
type citedDecl struct {
	file string
	name string
}

// declLine returns the 1-based line of the one top-level declaration named
// d.name in d.file. A name declared more than once (methods of two types) or
// not at all fails the test: the citation would be ambiguous or dangling.
func declLine(t *testing.T, d citedDecl) int {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, d.file), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", d.file, err)
	}
	var lines []int
	add := func(id *ast.Ident) {
		if id.Name == d.name {
			lines = append(lines, fset.Position(id.Pos()).Line)
		}
	}
	for _, decl := range f.Decls {
		switch decl := decl.(type) {
		case *ast.FuncDecl:
			if id := decl.Name; id.Name == d.name {
				lines = append(lines, fset.Position(decl.Pos()).Line)
			}
		case *ast.GenDecl:
			for _, spec := range decl.Specs {
				switch spec := spec.(type) {
				case *ast.TypeSpec:
					add(spec.Name)
				case *ast.ValueSpec:
					for _, id := range spec.Names {
						add(id)
					}
				}
			}
		}
	}
	if len(lines) != 1 {
		t.Fatalf("%s declares %s at lines %v, want exactly one declaration", d.file, d.name, lines)
	}
	return lines[0]
}

// appraisalSection returns the "Appraisal: the RFC 9334 Verifier" section of
// docs/attestation-verifier/architecture.md with every run of white space
// folded to one space, so a citation may wrap across lines.
func appraisalSection(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs/attestation-verifier/architecture.md"))
	if err != nil {
		t.Fatalf("read architecture.md: %v", err)
	}
	doc := string(raw)
	const heading = "## Appraisal: the RFC 9334 Verifier\n"
	start := strings.Index(doc, heading)
	if start < 0 {
		t.Fatalf("architecture.md has no %q section", strings.TrimSpace(heading))
	}
	section := doc[start+len(heading):]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	return strings.Join(strings.Fields(section), " ")
}

// TestArchitectureAppraisalCitationsResolve checks that every file:line the
// architecture document's appraisal section cites (the citations row
// verifier-appraisal-seam, #2625, relies on) is the line that declares the
// symbol it names, and that the section names the commits the move carried.
func TestArchitectureAppraisalCitationsResolve(t *testing.T) {
	const (
		pkg       = "pkg/attestation/appraisal/"
		servicer  = "pkg/xkms/servicer_attestation.go"
		perms     = "pkg/auth/permissions.go"
		sdkExport = "sdk/go/attestation_appraisal.go"
	)
	verifier := func(name string) citedDecl { return citedDecl{pkg + "verifier.go", name} }
	cases := []struct {
		format string
		decls  []citedDecl
	}{
		{"`NewStore` (`pkg/attestation/appraisal/store.go:%d`)", []citedDecl{{pkg + "store.go", "NewStore"}}},
		{"`DeleteEndorsement` (`pkg/attestation/appraisal/verifier.go:%d`, `:%d`, `:%d`)",
			[]citedDecl{verifier("PutEndorsement"), verifier("ListEndorsements"), verifier("DeleteEndorsement")}},
		{"`PutReferenceValues` (`verifier.go:%d`)", []citedDecl{verifier("PutReferenceValues")}},
		{"`DeleteReferenceValues` (`verifier.go:%d`, `:%d`, `:%d`)",
			[]citedDecl{verifier("GetReferenceValues"), verifier("ListReferenceValues"), verifier("DeleteReferenceValues")}},
		{"`AppraiseQuote` (`verifier.go:%d`)", []citedDecl{verifier("AppraiseQuote")}},
		{"`AppraiseHost` (`pkg/attestation/appraisal/host.go:%d`)", []citedDecl{{pkg + "host.go", "AppraiseHost"}}},
		{"`AppraiseContainer` (`pkg/attestation/appraisal/container.go:%d`)", []citedDecl{{pkg + "container.go", "AppraiseContainer"}}},
		{"(`SetAttestationAppraiser`, `pkg/xkms/servicer_attestation.go:%d`)", []citedDecl{{servicer, "SetAttestationAppraiser"}}},
		{"verbs (`:%d`–`:%d`)", []citedDecl{{servicer, "PutAttestationEndorsement"}, {servicer, "AppraiseAttestationQuote"}}},
		{"(`pkg/auth/permissions.go:%d`, `:%d`, `:%d`)", []citedDecl{
			{perms, "ResourceAttestationEndorsements"}, {perms, "ResourceAttestationReferenceValues"}, {perms, "ResourceAttestationVerifier"}}},
		{"`sdk/go/attestation_appraisal.go` (`NewAttestationAppraiser`, `NewAttestationAppraisalStore`, `:%d`, `:%d`)",
			[]citedDecl{{sdkExport, "NewAttestationAppraiser"}, {sdkExport, "NewAttestationAppraisalStore"}}},
	}
	section := appraisalSection(t)
	for _, tc := range cases {
		args := make([]any, len(tc.decls))
		for i, d := range tc.decls {
			args[i] = declLine(t, d)
		}
		if want := fmt.Sprintf(tc.format, args...); !strings.Contains(section, want) {
			t.Errorf("architecture.md appraisal section does not cite %s", want)
		}
	}
	// The move carried go-quicbaas history: the merge it entered at and the
	// commit each moved file's history starts from.
	for _, commit := range []string{"9a146f6d7", "3a7666548", "ff9f87846", "39847dfeb"} {
		if !strings.Contains(section, "`"+commit+"`") {
			t.Errorf("architecture.md appraisal section does not name commit %s of the move's history", commit)
		}
	}
}
