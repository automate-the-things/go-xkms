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
	"regexp"
	"strconv"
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

// parseRepoFile parses one Go file given relative to the repository root.
func parseRepoFile(t *testing.T, file string) (*token.FileSet, *ast.File) {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, filepath.Join(repoRoot, file), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	return fset, f
}

// onlyLine returns the one line in lines, failing the test when what names
// no line or more than one: the citation would be dangling or ambiguous.
func onlyLine(t *testing.T, what string, lines []int) int {
	t.Helper()
	if len(lines) != 1 {
		t.Fatalf("%s found at lines %v, want exactly one", what, lines)
	}
	return lines[0]
}

// embedLine returns the line at which interface iface in file embeds the
// interface named embed.
func embedLine(t *testing.T, file, iface, embed string) int {
	t.Helper()
	fset, f := parseRepoFile(t, file)
	var lines []int
	ast.Inspect(f, func(n ast.Node) bool {
		spec, ok := n.(*ast.TypeSpec)
		if !ok || spec.Name.Name != iface {
			return true
		}
		it, ok := spec.Type.(*ast.InterfaceType)
		if !ok {
			return false
		}
		for _, m := range it.Methods.List {
			if id, ok := m.Type.(*ast.Ident); ok && len(m.Names) == 0 && id.Name == embed {
				lines = append(lines, fset.Position(m.Pos()).Line)
			}
		}
		return false
	})
	return onlyLine(t, fmt.Sprintf("%s: %s embedding %s", file, iface, embed), lines)
}

// stringLit reports whether e is the string literal want.
func stringLit(e ast.Expr, want string) bool {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return false
	}
	s, err := strconv.Unquote(lit.Value)
	return err == nil && s == want
}

// callLine returns the line of the one call to fn in file whose leading
// arguments are the string literals args (a route registration).
func callLine(t *testing.T, file, fn string, args ...string) int {
	t.Helper()
	fset, f := parseRepoFile(t, file)
	var lines []int
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != fn || len(call.Args) < len(args) {
			return true
		}
		for i, a := range args {
			if !stringLit(call.Args[i], a) {
				return true
			}
		}
		lines = append(lines, fset.Position(call.Pos()).Line)
		return true
	})
	return onlyLine(t, fmt.Sprintf("%s: call %s%q", file, fn, args), lines)
}

// keyLine returns the line of the one composite-literal entry in file keyed
// by the string literal key (an MCP tool registration).
func keyLine(t *testing.T, file, key string) int {
	t.Helper()
	fset, f := parseRepoFile(t, file)
	var lines []int
	ast.Inspect(f, func(n ast.Node) bool {
		if kv, ok := n.(*ast.KeyValueExpr); ok && stringLit(kv.Key, key) {
			lines = append(lines, fset.Position(kv.Pos()).Line)
		}
		return true
	})
	return onlyLine(t, fmt.Sprintf("%s: entry %q", file, key), lines)
}

// appraisalSectionHeading opens the section of architecture.md the
// appraisal citations live in.
const appraisalSectionHeading = "## Appraisal: the RFC 9334 Verifier"

// foldedSection returns the section of the Markdown doc that opens with the
// heading line, up to the next level-2 heading, with every run of white space
// folded to one space, so a citation may wrap across lines. CRLF line endings
// (a Windows checkout) are read as LF. ok is false when doc has no such
// heading line.
func foldedSection(doc, heading string) (section string, ok bool) {
	doc = strings.ReplaceAll(doc, "\r\n", "\n")
	start := strings.Index(doc, heading+"\n")
	if start < 0 {
		return "", false
	}
	section = doc[start+len(heading)+1:]
	if end := strings.Index(section, "\n## "); end >= 0 {
		section = section[:end]
	}
	return strings.Join(strings.Fields(section), " "), true
}

// appraisalSection returns the folded appraisal section of
// docs/attestation-verifier/architecture.md.
func appraisalSection(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs/attestation-verifier/architecture.md"))
	if err != nil {
		t.Fatalf("read architecture.md: %v", err)
	}
	section, ok := foldedSection(string(raw), appraisalSectionHeading)
	if !ok {
		t.Fatalf("architecture.md has no %q section", appraisalSectionHeading)
	}
	return section
}

// TestFoldedSection_LineEndings checks that the section lookup reads an LF
// and a CRLF checkout of the same Markdown alike, and stops at the next
// level-2 heading.
func TestFoldedSection_LineEndings(t *testing.T) {
	const lf = "# Doc\n\n## Appraisal: the RFC 9334 Verifier\n\nCites `a.go:1`\nand `:2`.\n\n## Next\n\nnot in it\n"
	want := "Cites `a.go:1` and `:2`."
	for name, doc := range map[string]string{"lf": lf, "crlf": strings.ReplaceAll(lf, "\n", "\r\n")} {
		t.Run(name, func(t *testing.T) {
			got, ok := foldedSection(doc, appraisalSectionHeading)
			if !ok {
				t.Fatalf("foldedSection found no %q section", appraisalSectionHeading)
			}
			if got != want {
				t.Errorf("foldedSection = %q, want %q", got, want)
			}
		})
	}
	if _, ok := foldedSection("## Appraisal: the RFC 9334 Verifier and more\n", appraisalSectionHeading); ok {
		t.Error("foldedSection matched a heading line that only starts with the heading")
	}
}

// appraisalCitations returns every citation the architecture document's
// appraisal section must carry (the citations row verifier-appraisal-seam,
// #2625, relies on), each rendered with the line that declares the symbol it
// names at this commit.
func appraisalCitations(t *testing.T) []string {
	t.Helper()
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
		{"`PutEndorsement`, `ListEndorsements` and `DeleteEndorsement` (`pkg/attestation/appraisal/verifier.go:%d`, `:%d`, `:%d`)",
			[]citedDecl{verifier("PutEndorsement"), verifier("ListEndorsements"), verifier("DeleteEndorsement")}},
		{"`PutReferenceValues` (`verifier.go:%d`)", []citedDecl{verifier("PutReferenceValues")}},
		{"`GetReferenceValues`, `ListReferenceValues` and `DeleteReferenceValues` (`verifier.go:%d`, `:%d`, `:%d`)",
			[]citedDecl{verifier("GetReferenceValues"), verifier("ListReferenceValues"), verifier("DeleteReferenceValues")}},
		{"`AppraiseQuote` (`verifier.go:%d`)", []citedDecl{verifier("AppraiseQuote")}},
		{"`AppraiseHost` (`pkg/attestation/appraisal/host.go:%d`)", []citedDecl{{pkg + "host.go", "AppraiseHost"}}},
		{"`AppraiseContainer` (`pkg/attestation/appraisal/container.go:%d`)", []citedDecl{{pkg + "container.go", "AppraiseContainer"}}},
		{"(`SetAttestationAppraiser`, `pkg/xkms/servicer_attestation.go:%d`)", []citedDecl{{servicer, "SetAttestationAppraiser"}}},
		{"verbs (`:%d`–`:%d`)", []citedDecl{{servicer, "PutAttestationEndorsement"}, {servicer, "AppraiseAttestationQuote"}}},
		{"`attestation_endorsements`, `attestation_reference_values` and `attestation_verifier` (`pkg/auth/permissions.go:%d`, `:%d`, `:%d`)", []citedDecl{
			{perms, "ResourceAttestationEndorsements"}, {perms, "ResourceAttestationReferenceValues"}, {perms, "ResourceAttestationVerifier"}}},
		{"`sdk/go/attestation_appraisal.go` (`NewAttestationAppraiser`, `NewAttestationAppraisalStore`, `:%d`, `:%d`)",
			[]citedDecl{{sdkExport, "NewAttestationAppraiser"}, {sdkExport, "NewAttestationAppraisalStore"}}},
	}
	var want []string
	for _, tc := range cases {
		args := make([]any, len(tc.decls))
		for i, d := range tc.decls {
			args[i] = declLine(t, d)
		}
		want = append(want, fmt.Sprintf(tc.format, args...))
	}
	// The Transports paragraph: the service interface, its embedding in the
	// transport Client, the first REST route, the gRPC handler, the first MCP
	// tool and the error classifier each serve the appraisal verbs.
	transports := []struct {
		format string
		line   int
	}{
		{"`transport.AttestationAppraisalService` (`pkg/api/transport/types_attestation_appraisal.go:%d`)",
			declLine(t, citedDecl{"pkg/api/transport/types_attestation_appraisal.go", "AttestationAppraisalService"})},
		{"transport `Client` (`pkg/api/transport/client.go:%d`)",
			embedLine(t, "pkg/api/transport/client.go", "Client", "AttestationAppraisalService")},
		{"REST (`pkg/api/rest/routes.go:%d`)",
			callLine(t, "pkg/api/rest/routes.go", "permIf", "PUT", "/attestation/endorsements")},
		{"gRPC (`pkg/api/grpc/service_attestation_appraisal.go:%d`)",
			declLine(t, citedDecl{"pkg/api/grpc/service_attestation_appraisal.go", "PutAttestationEndorsement"})},
		{"MCP (`pkg/api/mcp/server.go:%d`)",
			keyLine(t, "pkg/api/mcp/server.go", "attestation.endorsement.put")},
		{"`apierrors.AttestationAppraisalClassOf` (`pkg/api/apierrors/tables.go:%d`)",
			declLine(t, citedDecl{"pkg/api/apierrors/tables.go", "AttestationAppraisalClassOf"})},
	}
	for _, tc := range transports {
		want = append(want, fmt.Sprintf(tc.format, tc.line))
	}
	return want
}

// lineCitation matches a line citation in Markdown code formatting: a path,
// a file name or nothing (shorthand), then a colon and a line number or
// range, as in `verifier.go:767`, `:742` or `errors.go:117-125`.
var lineCitation = regexp.MustCompile("`[^`\\s]*:[0-9][^`]*`")

// bareFileCitation matches a file-and-line reference written without
// backticks, for a file of any type, with or without an extension, such as
// (verifier.go:12), (docs/SPEC.md:153) or (Makefile:1), so a bare citation is
// caught as a backticked one is. The name must carry a letter: a time of day
// such as 12:30 does not match.
var bareFileCitation = regexp.MustCompile(`[\w./-]*[A-Za-z][\w./-]*:[0-9]+`)

// bareShorthandCitation matches a shorthand line number written without
// backticks: a colon and a line number at the start of the text or after a
// space, an opening bracket, a list separator or a closing backtick, as in
// "`verifier.go` at :12" or "`verifier.go`:12". A time of day such as
// 12:30 does not match: its colon follows a digit.
var bareShorthandCitation = regexp.MustCompile("(?:^|[\\s(\\[,;`]):[0-9]+")

// urlReference matches a URL with a scheme, as in a Markdown link to
// https://kms.example.com:8443: its authority may carry a port, which is not
// a line citation, so URLs are removed before citations are matched.
var urlReference = regexp.MustCompile(`[A-Za-z][A-Za-z0-9+.-]*://[^\s()<>\[\]` + "`" + `]*`)

// citationProblems returns one problem for each citation in want that the
// folded section does not carry, and one for each line citation the section
// carries that no citation in want accounts for, so a second, stale
// reference to a symbol fails beside its correct one.
func citationProblems(section string, want []string) []string {
	var problems []string
	rest := section
	for _, w := range want {
		if !strings.Contains(rest, w) {
			problems = append(problems, "does not cite "+w)
			continue
		}
		rest = strings.Replace(rest, w, "", 1)
	}
	rest = urlReference.ReplaceAllString(rest, "")
	for _, c := range lineCitation.FindAllString(rest, -1) {
		problems = append(problems, "carries the unchecked citation "+c)
	}
	unquoted := lineCitation.ReplaceAllString(rest, "")
	for _, c := range bareFileCitation.FindAllString(unquoted, -1) {
		problems = append(problems, "carries the unchecked citation "+c)
	}
	for _, c := range bareShorthandCitation.FindAllString(bareFileCitation.ReplaceAllString(unquoted, ""), -1) {
		problems = append(problems, "carries the unchecked citation "+strings.TrimLeft(c, " \t\n([,;`"))
	}
	return problems
}

// TestArchitectureAppraisalCitationsResolve checks that every file:line the
// architecture document's appraisal section cites (the citations row
// verifier-appraisal-seam, #2625, relies on) is the line that declares the
// symbol it names, and that the section names the commits the move carried.
func TestArchitectureAppraisalCitationsResolve(t *testing.T) {
	section := appraisalSection(t)
	for _, p := range citationProblems(section, appraisalCitations(t)) {
		t.Errorf("architecture.md appraisal section %s", p)
	}
	// The move carried go-quicbaas history: each commit is named in its role,
	// the merge the lineage entered at and the commit each file's history
	// starts from, so a commit attributed to the wrong file fails.
	for _, claim := range []string{
		"the go-quicbaas lineage enters at merge `9a146f6d7`",
		"Appraiser (`verifier.go`) is carried over from `3a7666548`",
		"the container appraisal (`container.go`) from `ff9f87846`",
		"the host appraisal (`host.go`) from `39847dfeb`",
		"the tenant-scoped store (`store.go`) was written here for the move (`e0953c105`)",
	} {
		if !strings.Contains(section, claim) {
			t.Errorf("architecture.md appraisal section does not state the move's history %q", claim)
		}
	}
}

// TestCitationProblems_InterfaceNamedWithItsLine checks that the transport
// interface citation fails when the document names another symbol beside the
// interface's line.
func TestCitationProblems_InterfaceNamedWithItsLine(t *testing.T) {
	section := appraisalSection(t)
	const named = "`transport.AttestationAppraisalService` (`pkg/api/transport/types_attestation_appraisal.go:"
	if !strings.Contains(section, named) {
		t.Fatalf("appraisal section does not name the interface beside its citation %q", named)
	}
	wrong := strings.Replace(section, "`transport.AttestationAppraisalService`", "`transport.Client`", 1)
	if problems := citationProblems(wrong, appraisalCitations(t)); len(problems) == 0 {
		t.Error("citationProblems found no problem when the interface citation names transport.Client")
	}
}

// TestCitationProblems_UnmatchedCitation checks that a citation the section
// carries beyond the expected ones fails, whether a full path, a file name or
// a shorthand line reference, even when the expected citation is also there.
func TestCitationProblems_UnmatchedCitation(t *testing.T) {
	section := appraisalSection(t)
	want := appraisalCitations(t)
	if problems := citationProblems(section, want); len(problems) != 0 {
		t.Fatalf("citationProblems on the document = %q, want none", problems)
	}
	for name, extra := range map[string]string{
		"file":                      " A second `AppraiseQuote` (`verifier.go:1`).",
		"path":                      " See `pkg/attestation/appraisal/verifier.go:1`.",
		"shorthand":                 " Also `:1`.",
		"range":                     " See `verifier.go:1-2`.",
		"bare path":                 " An extra `AppraiseQuote` (pkg/attestation/appraisal/verifier.go:1).",
		"bare file":                 " Also (verifier.go:1).",
		"bare non-Go file":          " Also (docs/SPEC.md:1).",
		"bare non-Go file name":     " Also (architecture.md:1).",
		"bare extensionless file":   " Also (Makefile:1).",
		"bare shorthand":            " See also `verifier.go` at :1.",
		"bare shorthand after code": " See also `verifier.go`:1.",
	} {
		t.Run(name, func(t *testing.T) {
			if problems := citationProblems(section+extra, want); len(problems) == 0 {
				t.Errorf("citationProblems found no problem with the extra citation %q", extra)
			}
		})
	}
}

// TestCitationProblems_URLWithPort proves a URL whose authority carries an
// explicit port is not read as a file-and-line citation, while a citation
// beside it is still caught.
func TestCitationProblems_URLWithPort(t *testing.T) {
	section := appraisalSection(t)
	want := appraisalCitations(t)
	for name, extra := range map[string]string{
		"markdown link":  " See [the KMS](https://kms.example.com:8443).",
		"link with path": " See [the KMS](https://kms.example.com:8443/v1/keys).",
		"autolink":       " See <https://kms.example.com:8443>.",
		"bare url":       " See https://kms.example.com:8443 for the endpoint.",
		"code span url":  " See `https://kms.example.com:8443`.",
	} {
		t.Run(name, func(t *testing.T) {
			if problems := citationProblems(section+extra, want); len(problems) != 0 {
				t.Errorf("citationProblems(%q) = %q, want none", extra, problems)
			}
		})
	}
	const extra = " See [the KMS](https://kms.example.com:8443) and (Makefile:1)."
	if problems := citationProblems(section+extra, want); len(problems) != 1 {
		t.Errorf("citationProblems(%q) = %q, want one problem for (Makefile:1)", extra, problems)
	}
}
