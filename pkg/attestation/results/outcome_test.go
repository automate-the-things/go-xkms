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

package results

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// declaredOutcomeWords reads the constants of type AppraisalOutcome from the
// appraisal package's source, so a word added there without a tier here
// fails the test.
func declaredOutcomeWords(t *testing.T) []appraisal.AppraisalOutcome {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", "appraisal", "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	var words []appraisal.AppraisalOutcome
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, spec := range gen.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				if typ, ok := vs.Type.(*ast.Ident); !ok || typ.Name != "AppraisalOutcome" {
					continue
				}
				for _, v := range vs.Values {
					lit, ok := v.(*ast.BasicLit)
					if !ok {
						t.Fatalf("%s: outcome word %v is not a literal", name, vs.Names)
					}
					word, err := strconv.Unquote(lit.Value)
					if err != nil {
						t.Fatal(err)
					}
					words = append(words, appraisal.AppraisalOutcome(word))
				}
			}
		}
	}
	return words
}

// TestOutcomeTable_CoversEveryOutcomeWord: each outcome word the appraisal
// package declares gives a layer's claim the tier stated for it.
func TestOutcomeTable_CoversEveryOutcomeWord(t *testing.T) {
	want := map[appraisal.AppraisalOutcome]Tier{
		appraisal.AppraisalPass:    TierAffirming,
		appraisal.AppraisalForged:  TierContraindicated,
		appraisal.AppraisalAbsent:  TierWarning,
		appraisal.AppraisalSkipped: TierNone,
	}
	words := declaredOutcomeWords(t)
	if len(words) != len(want) {
		t.Fatalf("declared outcome words = %q, want the %d words of this test", words, len(want))
	}
	iss, _ := newIssuer(t)
	for _, word := range words {
		t.Run(string(word), func(t *testing.T) {
			tier, ok := want[word]
			if !ok {
				t.Fatalf("outcome word %q has no stated tier", word)
			}
			ar := tpmAppraisal()
			ar.Checks[3].Outcome = word // baseline, the configuration claim's only check
			rs, err := iss.Results("acme", ar)
			if err != nil {
				t.Fatal(err)
			}
			if len(rs) != 2 || rs[1].Layer != LayerBoot {
				t.Fatalf("results = %+v, want hardware and boot layers", rs)
			}
			if got := rs[1].TrustVector.Configuration.Tier(); got != tier {
				t.Fatalf("configuration tier for %q = %s, want %s", word, got, tier)
			}
		})
	}
}

// TestIssuer_UnknownOutcomeWordRefused: a check whose outcome is outside the
// table fails the whole issue, whichever check it is and whatever the other
// checks say, so an unread verdict is never signed as no claim.
func TestIssuer_UnknownOutcomeWordRefused(t *testing.T) {
	cases := map[string]func(*appraisal.AttestationResult){
		"later word": func(ar *appraisal.AttestationResult) { ar.Checks[3].Outcome = "later" },
		"empty word": func(ar *appraisal.AttestationResult) { ar.Checks[3].Outcome = "" },
		"other case": func(ar *appraisal.AttestationResult) { ar.Checks[0].Outcome = "Pass" },
		"after a forged check": func(ar *appraisal.AttestationResult) {
			ar.Checks[0].Outcome = appraisal.AppraisalForged
			ar.Checks[3].Outcome = "later"
		},
		"check of no layer": func(ar *appraisal.AttestationResult) {
			ar.Checks = append(ar.Checks, check("other-check", "later"))
		},
	}
	iss, _ := newIssuer(t)
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			ar := tpmAppraisal()
			change(ar)
			if rs, err := iss.Results("acme", ar); !errors.Is(err, ErrInvalidResult) || rs != nil {
				t.Fatalf("Results = %+v, %v; want ErrInvalidResult", rs, err)
			}
			if tokens, err := iss.IssueResults("acme", ar); !errors.Is(err, ErrInvalidResult) || tokens != nil {
				t.Fatalf("IssueResults = %d tokens, %v; want ErrInvalidResult", len(tokens), err)
			}
		})
	}
}
