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

package cryptoagility

import (
	"errors"
	"sort"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// contractNames is the identifier table of the cryptographic agility
// contract §1, written from the pkg/types constants, so a renamed or
// re-spelled constant fails here.
func contractNames() map[Kind][]string {
	return map[Kind][]string{
		KindKeyAlgorithm: {
			string(types.AlgorithmRSA), string(types.AlgorithmECDSA),
			string(types.AlgorithmEd25519), string(types.AlgorithmAES),
			string(types.QuantumAlgorithmMLDSA44), string(types.QuantumAlgorithmMLDSA65),
			string(types.QuantumAlgorithmMLDSA87), string(types.QuantumAlgorithmMLKEM512),
			string(types.QuantumAlgorithmMLKEM768), string(types.QuantumAlgorithmMLKEM1024),
		},
		KindCurve: {
			string(types.CurveP256), string(types.CurveP384), string(types.CurveP521),
			string(types.CurveX25519), string(types.CurveEd25519),
			string(types.CurveP224), string(types.CurveSecp256k1),
		},
		KindHash: {
			string(types.HashSHA256), string(types.HashSHA384), string(types.HashSHA512),
			string(types.HashSHA3_256), string(types.HashSHA3_384), string(types.HashSHA3_512),
		},
		KindSignature: {
			string(types.SigECDSAWithSHA256), string(types.SigECDSAWithSHA384),
			string(types.SigECDSAWithSHA512), string(types.SigEd25519),
			string(types.SigSHA256WithRSAPSS), string(types.SigSHA384WithRSAPSS),
			string(types.SigSHA512WithRSAPSS), string(types.SigSHA256WithRSA),
			string(types.SigSHA384WithRSA), string(types.SigSHA512WithRSA),
			string(types.QuantumAlgorithmMLDSA44), string(types.QuantumAlgorithmMLDSA65),
			string(types.QuantumAlgorithmMLDSA87),
		},
		KindAEAD: {
			string(types.AEADAES128GCM), string(types.AEADAES192GCM), string(types.AEADAES256GCM),
			string(types.AEADChaCha20Poly1305), string(types.AEADXChaCha20Poly1305),
		},
		KindKeyWrap: {
			string(types.WrapRSAOAEPSHA256), string(types.WrapRSAOAEPSHA384),
			string(types.WrapRSAOAEPSHA512), string(types.WrapRSAAESKWSHA256),
			string(types.WrapAESKWP), string(types.WrapAES256KWP), string(types.WrapAESGCM),
		},
		KindKeyExchangeGroup: {
			"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024",
			string(types.CurveX25519), string(types.CurveP256), string(types.CurveP384),
			string(types.CurveP521),
		},
	}
}

func TestNames_ExactMatch(t *testing.T) {
	want := contractNames()
	got := map[Kind][]string{}
	for _, id := range Identifiers() {
		got[id.Kind] = append(got[id.Kind], string(id.Name))
	}
	for kind, names := range want {
		w := append([]string(nil), names...)
		g := append([]string(nil), got[kind]...)
		sort.Strings(w)
		sort.Strings(g)
		if strings.Join(w, ",") != strings.Join(g, ",") {
			t.Errorf("%s names = %v, want %v", kind, g, w)
		}
		for _, n := range names {
			id, err := Lookup(kind, Name(n))
			if err != nil {
				t.Errorf("Lookup(%s, %q): %v", kind, n, err)
				continue
			}
			if string(id.Name) != n || id.Kind != kind {
				t.Errorf("Lookup(%s, %q) = %+v", kind, n, id)
			}
			for _, changed := range []string{strings.ToLower(n), strings.ToUpper(n)} {
				if changed == n {
					continue
				}
				if _, err := Lookup(kind, Name(changed)); !errors.Is(err, ErrUnknownAlgorithm) {
					t.Errorf("Lookup(%s, %q) err = %v, want ErrUnknownAlgorithm", kind, changed, err)
				}
			}
		}
	}
	if len(got) != len(want) {
		t.Errorf("identifier kinds = %d, want %d", len(got), len(want))
	}
	for _, tc := range []struct {
		kind Kind
		name string
	}{
		{KindHash, "SHA-257"},
		{KindHash, string(types.HashMD5)},
		{KindHash, " SHA-256"},
		{KindHash, ""},
		{KindHash, string(types.AEADAES256GCM)},
		{KindSignature, string(types.SigSHA1WithRSA)},
		{KindKeyWrap, string(types.WrapRSAOAEPSHA1)},
		{Kind(0), string(types.HashSHA256)},
	} {
		if _, err := Lookup(tc.kind, Name(tc.name)); !errors.Is(err, ErrUnknownAlgorithm) {
			t.Errorf("Lookup(%s, %q) err = %v, want ErrUnknownAlgorithm", tc.kind, tc.name, err)
		}
	}
}

func TestClasses(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name string
		want Class
	}{
		{KindSignature, string(types.SigECDSAWithSHA384), ClassClassical},
		{KindSignature, string(types.SigEd25519), ClassClassical},
		{KindSignature, string(types.SigSHA256WithRSAPSS), ClassClassical},
		{KindSignature, string(types.SigSHA512WithRSA), ClassClassical},
		{KindSignature, string(types.QuantumAlgorithmMLDSA65), ClassPostQuantum},
		{KindSignature, "ECDSA-SHA384+ML-DSA-65", ClassHybrid},
		{KindKeyAlgorithm, string(types.AlgorithmRSA), ClassClassical},
		{KindKeyAlgorithm, string(types.QuantumAlgorithmMLKEM768), ClassPostQuantum},
		{KindKeyWrap, string(types.WrapAES256KWP), ClassClassical},
		{KindSuite, "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM", ClassClassical},
		{KindSuite, "ML-KEM-768/HKDF-SHA-384/AES-256-GCM", ClassPostQuantum},
		{KindSuite, "DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM", ClassHybrid},
		{KindHash, string(types.HashSHA256), ClassNone},
		{KindAEAD, string(types.AEADAES256GCM), ClassNone},
		{KindCurve, string(types.CurveP384), ClassNone},
	} {
		got, err := ClassOf(tc.kind, Name(tc.name))
		if err != nil {
			t.Errorf("ClassOf(%s, %q): %v", tc.kind, tc.name, err)
			continue
		}
		if got != tc.want {
			t.Errorf("ClassOf(%s, %q) = %s, want %s", tc.kind, tc.name, got, tc.want)
		}
	}
	for name, want := range map[Name]Class{
		"X25519MLKEM768":        ClassHybrid,
		"SecP256r1MLKEM768":     ClassHybrid,
		"SecP384r1MLKEM1024":    ClassHybrid,
		"MLKEM1024":             ClassPostQuantum,
		Name(types.CurveX25519): ClassClassical,
		Name(types.CurveP256):   ClassClassical,
		Name(types.CurveP384):   ClassClassical,
		Name(types.CurveP521):   ClassClassical,
	} {
		got, err := ClassOf(KindKeyExchangeGroup, name)
		if err != nil {
			t.Errorf("ClassOf(%s, %q): %v", KindKeyExchangeGroup, name, err)
			continue
		}
		if got != want {
			t.Errorf("ClassOf(%s, %q) = %s, want %s", KindKeyExchangeGroup, name, got, want)
		}
	}
	if _, err := ClassOf(KindSignature, "ECDSA-SHA1"); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("ClassOf unknown err = %v, want ErrUnknownAlgorithm", err)
	}
}

func TestFIPS_OutsideModule(t *testing.T) {
	// §2 and §4: ML-KEM-512 is implemented outside the Go Cryptographic
	// Module and refuses in FIPS mode itself, and crypto/tls does not offer
	// the group X25519 there; nothing else is listed, because go-xkms keeps
	// no approved list of its own.
	for _, id := range Identifiers() {
		want := id.Name == Name(types.QuantumAlgorithmMLKEM512) ||
			(id.Kind == KindKeyExchangeGroup && id.Name == Name(types.CurveX25519))
		if id.OutsideFIPSModule != want {
			t.Errorf("%s %q OutsideFIPSModule = %v, want %v", id.Kind, id.Name, id.OutsideFIPSModule, want)
		}
	}
	s, err := ParseSuite("ML-KEM-512/HKDF-SHA-256/AES-256-GCM")
	if err != nil {
		t.Fatalf("ParseSuite: %v", err)
	}
	if !s.OutsideFIPSModule() {
		t.Error("an ML-KEM-512 suite must report OutsideFIPSModule")
	}
	s, err = ParseSuite("DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM")
	if err != nil {
		t.Fatalf("ParseSuite: %v", err)
	}
	if s.OutsideFIPSModule() {
		t.Error("a P-256 + ML-KEM-768 suite must not report OutsideFIPSModule")
	}
}

func TestKindAndClassStrings(t *testing.T) {
	for k := KindKeyAlgorithm; k <= KindKeyExchangeGroup; k++ {
		if s := k.String(); s == "" || strings.HasPrefix(s, "Kind(") {
			t.Errorf("Kind(%d).String() = %q", int(k), s)
		}
	}
	if s := Kind(99).String(); s != "Kind(99)" {
		t.Errorf("Kind(99).String() = %q", s)
	}
	for c, want := range map[Class]string{
		ClassNone: "none", ClassClassical: "classical",
		ClassPostQuantum: "post-quantum", ClassHybrid: "hybrid", Class(9): "Class(9)",
	} {
		if got := c.String(); got != want {
			t.Errorf("Class(%d).String() = %q, want %q", int(c), got, want)
		}
	}
}

func TestParseClass_RoundTripsString(t *testing.T) {
	for _, c := range []Class{ClassNone, ClassClassical, ClassPostQuantum, ClassHybrid} {
		got, err := ParseClass(c.String())
		if err != nil || got != c {
			t.Errorf("ParseClass(%q) = %v, %v; want %v", c.String(), got, err, c)
		}
	}
	if got, err := ParseClass(""); err != nil || got != ClassNone {
		t.Errorf("ParseClass(\"\") = %v, %v; want none", got, err)
	}
	if _, err := ParseClass("quantum-ish"); !errors.Is(err, ErrInvalidPolicy) {
		t.Errorf("ParseClass(quantum-ish) err = %v; want ErrInvalidPolicy", err)
	}
}
