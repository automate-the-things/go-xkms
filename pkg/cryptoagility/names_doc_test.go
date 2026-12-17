package cryptoagility

import (
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// engineeringDoc is the normative crypto-agility contract whose section 1
// table is the canonical list of algorithm names.
const engineeringDoc = "../../docs/crypto-agility/engineering.md"

// docKinds maps the Kind column of the section 1 table to the Kind whose
// names that row lists. The suite and hybrid rows are grammars, not name
// lists, and are held by the suite and identifier golden tests.
var docKinds = map[string]Kind{
	"Key algorithm":              KindKeyAlgorithm,
	"Post-quantum key algorithm": KindKeyAlgorithm,
	"Curve":                      KindCurve,
	"Hash":                       KindHash,
	"Signature":                  KindSignature,
	"AEAD":                       KindAEAD,
	"Key wrap":                   KindKeyWrap,
}

var backticked = regexp.MustCompile("`([^`]+)`")

// canonicalTableNames reads the names of each Kind from the section 1 table of
// the contract. For the signature row it also returns the post-quantum
// signature names, which the table names by their key algorithm.
func canonicalTableNames(t *testing.T) (map[Kind][]string, string) {
	t.Helper()
	b, err := os.ReadFile(engineeringDoc)
	if err != nil {
		t.Fatalf("read %s: %v", engineeringDoc, err)
	}
	doc := string(b)
	start := strings.Index(doc, "## 1. Identifiers")
	end := strings.Index(doc, "## 2. ")
	if start < 0 || end < start {
		t.Fatalf("%s has no section 1 before section 2", engineeringDoc)
	}
	names := map[Kind][]string{}
	var pqSignatures string
	for _, line := range strings.Split(doc[start:end], "\n") {
		cells := strings.Split(line, "|")
		if len(cells) != 5 {
			continue
		}
		kind, ok := docKinds[strings.TrimSpace(cells[1])]
		if !ok {
			continue
		}
		list := cells[3]
		if kind == KindSignature {
			list, pqSignatures, _ = strings.Cut(list, ";")
		}
		for _, m := range backticked.FindAllStringSubmatch(list, -1) {
			names[kind] = append(names[kind], m[1])
		}
	}
	if len(names) != len(contractNames()) {
		t.Fatalf("section 1 of %s lists %d kinds, want %d", engineeringDoc, len(names), len(contractNames()))
	}
	return names, pqSignatures
}

// TestNames_MatchTheCanonicalTable holds the contract list of
// TestNames_ExactMatch to the canonical table in section 1 of the
// crypto-agility engineering contract, so the code, the test list and the
// doc table cannot drift apart.
func TestNames_MatchTheCanonicalTable(t *testing.T) {
	table, pqSignatures := canonicalTableNames(t)
	keyAlgorithms := map[string]bool{}
	for _, n := range table[KindKeyAlgorithm] {
		keyAlgorithms[n] = true
	}
	if !strings.Contains(pqSignatures, "named by their key algorithm") {
		t.Fatalf("the signature row no longer says post-quantum signatures are named by their key algorithm: %q", pqSignatures)
	}
	for kind, want := range contractNames() {
		got := append([]string(nil), table[kind]...)
		var expect []string
		for _, n := range want {
			if kind == KindSignature && strings.HasPrefix(n, "ML-DSA-") {
				if !keyAlgorithms[n] {
					t.Errorf("signature %s is not a key algorithm of the canonical table", n)
				}
				continue
			}
			expect = append(expect, n)
		}
		sort.Strings(got)
		sort.Strings(expect)
		if strings.Join(got, ",") != strings.Join(expect, ",") {
			t.Errorf("%s: canonical table lists %v, contract list has %v", kind, got, expect)
		}
	}
}
