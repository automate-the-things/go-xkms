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

package cryptoagility_test

import (
	"bytes"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// updateIdentifiersGolden regenerates the algorithm-identifier golden. The
// crypto-agility identifiers and their registry code points are a public
// surface (SPEC row public-surface-stability). Before the version 1
// release-candidate freeze they may change: regenerate with -update.
var updateIdentifiersGolden = flag.Bool("update", false,
	"regenerate the algorithm-identifier golden under testdata")

const identifiersGoldenPath = "testdata/algorithm-identifiers.golden"

// identifierSurface renders every identifier and every registry mapping,
// one per line, in table order.
func identifierSurface() []byte {
	var b strings.Builder
	b.WriteString("# crypto-agility algorithm identifiers: kind name class outside-fips-module\n")
	for _, id := range cryptoagility.Identifiers() {
		fmt.Fprintf(&b, "identifier %s %s %s %t\n", id.Kind, id.Name, id.Class, id.OutsideFIPSModule)
	}
	b.WriteString("# registry code points: registry kind name value\n")
	for _, e := range cryptoagility.RegistryEntries() {
		fmt.Fprintf(&b, "registry %s %s %s %s\n", e.Registry, e.Kind, e.Name, e.Value)
	}
	b.WriteString("# composed names, parsed and re-encoded: kind name class\n")
	for _, c := range composedNames {
		b.WriteString(composedLine(c.kind, c.name))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

// composedNames are representative published suite and hybrid signature
// names. Identifiers and RegistryEntries do not list composed names, so the
// golden pins these through ParseName and the Suite and Hybrid encoders.
// The first suite is the one key release offers
// (keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM).
var composedNames = []struct {
	kind cryptoagility.Kind
	name string
}{
	{cryptoagility.KindSuite, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"},
	{cryptoagility.KindSuite, "DHKEM-X25519/HKDF-SHA-256/AES-256-GCM"},
	{cryptoagility.KindSuite, "DHKEM-X25519/HKDF-SHA-256/ChaCha20-Poly1305"},
	{cryptoagility.KindSuite, "DHKEM-P-384/HKDF-SHA-512/AES-128-GCM"},
	{cryptoagility.KindSuite, "ML-KEM-768/HKDF-SHA-256/AES-256-GCM"},
	{cryptoagility.KindSuite, "ML-KEM-1024/HKDF-SHA-384/AES-256-GCM"},
	{cryptoagility.KindSuite, "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM"},
	{cryptoagility.KindSuite, "DHKEM-X25519+ML-KEM-768/HKDF-SHA-256/AES-256-GCM"},
	{cryptoagility.KindSuite, "DHKEM-P-384+ML-KEM-1024/HKDF-SHA3-384/AES-256-GCM"},
	{cryptoagility.KindSignature, "ECDSA-SHA384+ML-DSA-65"},
	{cryptoagility.KindSignature, "Ed25519+ML-DSA-44"},
	{cryptoagility.KindSignature, "SHA512-RSA-PSS+ML-DSA-87"},
}

// composedLine renders a composed name as the current code reads and
// writes it: ParseName, then the Suite or Hybrid string encoder, then
// ClassOf. A name the code refuses renders as "refused", so the golden
// comparison fails on it.
func composedLine(kind cryptoagility.Kind, name string) string {
	parsed, err := cryptoagility.ParseName(kind, name)
	if err != nil {
		return fmt.Sprintf("composed %s %s refused: %v", kind, name, err)
	}
	var encoded string
	if kind == cryptoagility.KindSuite {
		s, err := cryptoagility.ParseSuite(string(parsed))
		if err != nil {
			return fmt.Sprintf("composed %s %s refused: %v", kind, name, err)
		}
		encoded = s.String()
	} else {
		h, err := cryptoagility.ParseHybrid(string(parsed))
		if err != nil {
			return fmt.Sprintf("composed %s %s refused: %v", kind, name, err)
		}
		encoded = h.String()
	}
	class, err := cryptoagility.ClassOf(kind, cryptoagility.Name(encoded))
	if err != nil {
		return fmt.Sprintf("composed %s %s refused: %v", kind, name, err)
	}
	return fmt.Sprintf("composed %s %s %s", kind, encoded, class)
}

// TestIdentifiersGolden_SurfaceMatchesTheGolden fails on any change to an
// algorithm identifier or registry code point.
func TestIdentifiersGolden_SurfaceMatchesTheGolden(t *testing.T) {
	got := identifierSurface()
	if *updateIdentifiersGolden {
		if err := os.MkdirAll(filepath.Dir(identifiersGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(identifiersGoldenPath, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(identifiersGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", identifiersGoldenPath, err)
	}
	if bytes.Equal(got, want) {
		return
	}
	gotLines := lineSet(got)
	for _, l := range strings.Split(strings.TrimSpace(string(want)), "\n") {
		if !gotLines[l] {
			t.Errorf("removed or changed: %s", l)
		}
	}
	wantLines := lineSet(want)
	for _, l := range strings.Split(strings.TrimSpace(string(got)), "\n") {
		if !wantLines[l] {
			t.Errorf("added: %s", l)
		}
	}
	t.Fatal("the algorithm-identifier surface changed; before the release-candidate freeze regenerate with -update")
}

// TestIdentifiersGolden_EveryGoldenNameStillParses reads each identifier of
// the golden with the current code: a name a stored key or policy carries
// must still resolve to the same kind and class.
func TestIdentifiersGolden_EveryGoldenNameStillParses(t *testing.T) {
	want, err := os.ReadFile(identifiersGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v", identifiersGoldenPath, err)
	}
	kinds := map[string]cryptoagility.Kind{}
	for _, id := range cryptoagility.Identifiers() {
		kinds[id.Kind.String()] = id.Kind
	}
	n := 0
	for _, l := range strings.Split(string(want), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "identifier" {
			continue
		}
		if len(f) != 5 {
			t.Errorf("golden line is not kind name class fips: %q", l)
			continue
		}
		n++
		kind, ok := kinds[f[1]]
		if !ok {
			t.Errorf("golden identifier %s: kind %s is gone", f[2], f[1])
			continue
		}
		id, err := cryptoagility.Lookup(kind, cryptoagility.Name(f[2]))
		if err != nil {
			t.Errorf("golden identifier %s %s: %v", f[1], f[2], err)
			continue
		}
		if id.Class.String() != f[3] {
			t.Errorf("golden identifier %s %s class = %s, want %s", f[1], f[2], id.Class, f[3])
		}
	}
	if n == 0 {
		t.Fatal("the golden lists no identifier")
	}
}

// TestIdentifiersGolden_EveryGoldenComposedNameStillParses reads each suite
// and hybrid name of the golden with the current code: it must parse, its
// encoder must write it back unchanged, and its class must hold.
func TestIdentifiersGolden_EveryGoldenComposedNameStillParses(t *testing.T) {
	want, err := os.ReadFile(identifiersGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s: %v", identifiersGoldenPath, err)
	}
	kinds := map[string]cryptoagility.Kind{
		cryptoagility.KindSuite.String():     cryptoagility.KindSuite,
		cryptoagility.KindSignature.String(): cryptoagility.KindSignature,
	}
	seen := map[cryptoagility.Kind]int{}
	for _, l := range strings.Split(string(want), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || f[0] != "composed" {
			continue
		}
		if len(f) != 4 {
			t.Errorf("golden line is not kind name class: %q", l)
			continue
		}
		kind, ok := kinds[f[1]]
		if !ok {
			t.Errorf("golden composed name %s: kind %s is not suite or signature", f[2], f[1])
			continue
		}
		seen[kind]++
		if got := composedLine(kind, f[2]); got != l {
			t.Errorf("golden composed name:\n got  %s\n want %s", got, l)
		}
	}
	if seen[cryptoagility.KindSuite] == 0 || seen[cryptoagility.KindSignature] == 0 {
		t.Fatalf("the golden lists %d suites and %d hybrid signatures, want both",
			seen[cryptoagility.KindSuite], seen[cryptoagility.KindSignature])
	}
}

func lineSet(b []byte) map[string]bool {
	m := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		m[l] = true
	}
	return m
}
