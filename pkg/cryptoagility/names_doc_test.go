package cryptoagility

import (
	"fmt"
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
	"Key algorithm":                KindKeyAlgorithm,
	"Post-quantum key algorithm":   KindKeyAlgorithm,
	"Curve":                        KindCurve,
	"Hash":                         KindHash,
	"Signature":                    KindSignature,
	"AEAD":                         KindAEAD,
	"Key wrap":                     KindKeyWrap,
	"Key-exchange group (**new**)": KindKeyExchangeGroup,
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
	if !strings.Contains(pqSignatures, "named by their key algorithm") {
		t.Fatalf("the signature row no longer says post-quantum signatures are named by their key algorithm: %q", pqSignatures)
	}
	for _, f := range canonicalNameFaults(table, contractNames()) {
		t.Error(f)
	}
}

// canonicalNameFaults reports each way the contract list differs from the
// canonical table. The table names post-quantum signatures by their key
// algorithm, so the contract's ML-DSA signatures must equal the table's
// ML-DSA key algorithms, both ways: one the code drops is a fault, as is one
// the table has no key algorithm for.
func canonicalNameFaults(table, contract map[Kind][]string) []string {
	var faults []string
	var tableMLDSA []string
	for _, n := range table[KindKeyAlgorithm] {
		if strings.HasPrefix(n, "ML-DSA-") {
			tableMLDSA = append(tableMLDSA, n)
		}
	}
	for _, kind := range sortedKinds(contract) {
		got := append([]string(nil), table[kind]...)
		var expect, mldsa []string
		for _, n := range contract[kind] {
			if kind == KindSignature && strings.HasPrefix(n, "ML-DSA-") {
				mldsa = append(mldsa, n)
				continue
			}
			expect = append(expect, n)
		}
		sort.Strings(got)
		sort.Strings(expect)
		if strings.Join(got, ",") != strings.Join(expect, ",") {
			faults = append(faults, fmt.Sprintf("%s: canonical table lists %v, contract list has %v", kind, got, expect))
		}
		if kind == KindSignature {
			want := append([]string(nil), tableMLDSA...)
			sort.Strings(want)
			sort.Strings(mldsa)
			if strings.Join(mldsa, ",") != strings.Join(want, ",") {
				faults = append(faults, fmt.Sprintf("%s: post-quantum signatures %v, want the table's ML-DSA key algorithms %v", kind, mldsa, want))
			}
		}
	}
	return faults
}

func sortedKinds(m map[Kind][]string) []Kind {
	out := make([]Kind, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// TestNames_CanonicalCheckCatchesARemovedMLDSASignature drops each ML-DSA
// signature from the contract list in turn and requires the canonical-name
// check to report it, and requires it to report an ML-DSA signature the
// table has no key algorithm for.
func TestNames_CanonicalCheckCatchesARemovedMLDSASignature(t *testing.T) {
	table, _ := canonicalTableNames(t)
	if faults := canonicalNameFaults(table, contractNames()); len(faults) != 0 {
		t.Fatalf("unaltered contract list: %v", faults)
	}
	sigs := contractNames()[KindSignature]
	var removed int
	for i, n := range sigs {
		if !strings.HasPrefix(n, "ML-DSA-") {
			continue
		}
		removed++
		contract := contractNames()
		contract[KindSignature] = append(append([]string(nil), sigs[:i]...), sigs[i+1:]...)
		if faults := canonicalNameFaults(table, contract); len(faults) == 0 {
			t.Errorf("contract list without signature %s passed the canonical-name check", n)
		}
	}
	if removed == 0 {
		t.Fatal("the contract list has no ML-DSA signature to remove")
	}
	contract := contractNames()
	contract[KindSignature] = append(append([]string(nil), sigs...), "ML-DSA-99")
	if faults := canonicalNameFaults(table, contract); len(faults) == 0 {
		t.Error("contract list with signature ML-DSA-99, which the table has no key algorithm for, passed the canonical-name check")
	}
}
