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
	"slices"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	suiteP256   = Name("DHKEM-P-256/HKDF-SHA-256/AES-256-GCM")
	suiteP384   = Name("DHKEM-P-384/HKDF-SHA-384/AES-256-GCM")
	suiteX25519 = Name("DHKEM-X25519/HKDF-SHA-256/ChaCha20-Poly1305")
	suiteHybrid = Name("DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM")
	suiteAES128 = Name("DHKEM-P-256/HKDF-SHA-256/AES-128-GCM")
)

// supportedAll is every table name plus the suites the tests use, as a
// build that supports them all would report.
func supportedAll() Set {
	s := NewSet(suiteP256, suiteP384, suiteX25519, suiteHybrid, suiteAES128)
	for _, id := range Identifiers() {
		s[id.Name] = struct{}{}
	}
	return s
}

func sortedNames(s Set) []Name {
	out := make([]Name, 0, len(s))
	for n := range s {
		out = append(out, n)
	}
	slices.Sort(out)
	return out
}

func mustAllowed(t *testing.T, use Use, supported Set, operator, tenant *Policy, key *Key) Set {
	t.Helper()
	got, err := Allowed(use, supported, operator, tenant, key)
	if err != nil {
		t.Fatalf("Allowed(%s): %v", use, err)
	}
	return got
}

func TestAllowed_NoPolicyIsSupported(t *testing.T) {
	supported := supportedAll()
	got := mustAllowed(t, UseKeyReleaseWrap, supported, nil, nil, nil)
	want := []Name{suiteAES128, suiteP256, suiteP384, suiteHybrid, suiteX25519}
	slices.Sort(want)
	if !slices.Equal(sortedNames(got), want) {
		t.Fatalf("allowed = %v, want the supported suites %v", sortedNames(got), want)
	}
}

func TestAllowed_TenantOnlyNarrows(t *testing.T) {
	supported := supportedAll()
	operator := &Policy{Uses: []UsePolicy{{
		Use:     UseKeyReleaseWrap,
		Allowed: []Name{suiteP256, suiteP384},
	}}}
	for _, tc := range []struct {
		desc   string
		tenant *Policy
		want   []Name
	}{
		{"no tenant policy keeps the operator set", nil, []Name{suiteP256, suiteP384}},
		{"tenant narrows to one", &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP384}}}},
			[]Name{suiteP384}},
		{"tenant naming what the operator forbids gains nothing",
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP384, suiteHybrid, suiteX25519}}}},
			[]Name{suiteP384}},
		{"tenant naming only forbidden names allows nothing",
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteHybrid}}}},
			[]Name{}},
		{"tenant without an allow-list cannot widen",
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, MinStrength: 128}}},
			[]Name{suiteP256, suiteP384}},
		{"tenant policy of another use leaves this one",
			&Policy{Uses: []UsePolicy{{Use: UseStoredSecret, Allowed: []Name{Name(types.AEADAES256GCM)}}}},
			[]Name{suiteP256, suiteP384}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got := mustAllowed(t, UseKeyReleaseWrap, supported, operator, tc.tenant, nil)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(sortedNames(got), want) {
				t.Fatalf("allowed = %v, want %v", sortedNames(got), want)
			}
			operatorOnly := mustAllowed(t, UseKeyReleaseWrap, supported, operator, nil, nil)
			for n := range got {
				if !operatorOnly.Contains(n) {
					t.Errorf("tenant policy added %q, outside the operator's set", n)
				}
			}
		})
	}
}

func TestAllowed_Filters(t *testing.T) {
	supported := supportedAll()
	for _, tc := range []struct {
		desc     string
		use      Use
		operator *Policy
		key      *Key
		want     []Name
	}{
		{"unsupported allow-list names are absent", UseKeyReleaseWrap,
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap,
				Allowed: []Name{suiteP256, "DHKEM-P-521/HKDF-SHA-512/AES-256-GCM"}}}},
			nil, []Name{suiteP256}},
		{"minimum strength", UseKeyReleaseWrap,
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, MinStrength: 192}}},
			nil, []Name{suiteP384, suiteHybrid}},
		{"required class", UseKeyReleaseWrap,
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, RequiredClass: ClassHybrid}}},
			nil, []Name{suiteHybrid}},
		{"retired names leave new use", UseKeyReleaseWrap,
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap,
				Allowed: []Name{suiteP256, suiteP384},
				Retired: []Retirement{{Name: suiteP256, VerifyUntil: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}}}}},
			nil, []Name{suiteP384}},
		{"the key's own algorithm", UseKeyServiceWrap, nil,
			&Key{Names: NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA512)), Bits: 2048},
			[]Name{Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA512)}},
		{"names of another kind are not this use's", UseStoredSecret, nil,
			nil, []Name{
				Name(types.AEADAES128GCM), Name(types.AEADAES192GCM), Name(types.AEADAES256GCM),
				Name(types.AEADChaCha20Poly1305), Name(types.AEADXChaCha20Poly1305)}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got := mustAllowed(t, tc.use, supported, tc.operator, nil, tc.key)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(sortedNames(got), want) {
				t.Fatalf("allowed = %v, want %v", sortedNames(got), want)
			}
		})
	}
}

func TestAllowed_UnknownUse(t *testing.T) {
	if _, err := Allowed(Use("no-such-use"), supportedAll(), nil, nil, nil); !errors.Is(err, ErrUnknownUse) {
		t.Fatalf("err = %v, want ErrUnknownUse", err)
	}
}

// TestAllowed_RefusesMalformedPolicy: a policy Validate refuses is refused
// by Allowed, whether it is the operator's or the tenant's, so a decoded
// document handed straight to Allowed cannot drop a limit.
func TestAllowed_RefusesMalformedPolicy(t *testing.T) {
	strict := UsePolicy{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP384}}
	for _, tc := range []struct {
		desc string
		p    *Policy
		want error
	}{
		{"negative minimum strength", &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, MinStrength: -1}}}, ErrInvalidPolicy},
		{"use listed twice", &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap}, strict}}, ErrInvalidPolicy},
		{"unknown class", &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, RequiredClass: Class(9)}}}, ErrInvalidPolicy},
		{"unknown use", &Policy{Uses: []UsePolicy{{Use: "no-such-use"}}}, ErrUnknownUse},
		{"name of another kind", &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap,
			Allowed: []Name{Name(types.HashSHA256)}}}}, ErrMalformedName},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			if got, err := Allowed(UseKeyReleaseWrap, supportedAll(), tc.p, nil, nil); !errors.Is(err, tc.want) || got != nil {
				t.Errorf("operator: Allowed = %v, %v; want %v", sortedNames(got), err, tc.want)
			}
			if got, err := Allowed(UseKeyReleaseWrap, supportedAll(), nil, tc.p, nil); !errors.Is(err, tc.want) || got != nil {
				t.Errorf("tenant: Allowed = %v, %v; want %v", sortedNames(got), err, tc.want)
			}
		})
	}
}

// TestAllowed_ECDSACurveAgainstMinimum: one minimum, one signature name,
// two curves. ECDSA-SHA256 by a P-224 key (DSSE accepts it) is 112 bits
// and refused at 128; by a P-256 key it is 128 and allowed. With no key
// the name is held to the smallest curve.
func TestAllowed_ECDSACurveAgainstMinimum(t *testing.T) {
	es256 := Name(types.SigECDSAWithSHA256)
	operator := &Policy{Uses: []UsePolicy{{Use: UseSignedDocument, MinStrength: 128}}}
	for _, tc := range []struct {
		desc string
		key  *Key
		want []Name
	}{
		{"P-224 key", &Key{Names: NewSet(es256), Curve: Name(types.CurveP224)}, []Name{}},
		{"P-256 key", &Key{Names: NewSet(es256), Curve: Name(types.CurveP256)}, []Name{es256}},
		{"key without a curve", &Key{Names: NewSet(es256)}, []Name{}},
		{"unknown curve", &Key{Names: NewSet(es256), Curve: "P-192"}, []Name{}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got := mustAllowed(t, UseSignedDocument, supportedAll(), operator, nil, tc.key)
			if !slices.Equal(sortedNames(got), tc.want) {
				t.Fatalf("allowed = %v, want %v", sortedNames(got), tc.want)
			}
		})
	}
	if got := mustAllowed(t, UseSignedDocument, supportedAll(), operator, nil, nil); got.Contains(es256) ||
		got.Contains(Name(types.SigECDSAWithSHA384)) {
		t.Fatalf("no key: allowed %v holds an ECDSA name rated on a larger curve than P-224", sortedNames(got))
	}
}

// TestAllowed_MinRSAModulus: a 3072-bit minimum keeps the same wrap and
// signature names for a 3072-bit key and refuses them for a 2048-bit key;
// names that use no RSA key are not limited by it.
func TestAllowed_MinRSAModulus(t *testing.T) {
	oaep, kwp := Name(types.WrapRSAOAEPSHA256), Name(types.WrapAES256KWP)
	ps384 := Name(types.SigSHA384WithRSAPSS)
	for _, tc := range []struct {
		desc string
		use  Use
		key  *Key
		name Name
		want bool
	}{
		{"wrap to a 2048-bit key", UseKeyServiceWrap, &Key{Names: NewSet(oaep), Bits: 2048}, oaep, false},
		{"wrap to a 3072-bit key", UseKeyServiceWrap, &Key{Names: NewSet(oaep), Bits: 3072}, oaep, true},
		{"wrap with no key", UseKeyServiceWrap, nil, oaep, false},
		{"AES wrap", UseKeyServiceWrap, nil, kwp, true},
		{"signature by a 2048-bit key", UseSignedDocument, &Key{Names: NewSet(ps384), Bits: 2048}, ps384, false},
		{"signature by a 4096-bit key", UseSignedDocument, &Key{Names: NewSet(ps384), Bits: 4096}, ps384, true},
		{"hybrid with an RSA half", UseSignedDocument, &Key{Bits: 2048}, "SHA384-RSA-PSS+ML-DSA-65", false},
		{"ECDSA signature", UseSignedDocument, nil, Name(types.SigECDSAWithSHA384), true},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			operator := &Policy{Uses: []UsePolicy{{Use: tc.use, MinRSAModulus: 3072}}}
			supported := supportedAll()
			supported[tc.name] = struct{}{}
			got := mustAllowed(t, tc.use, supported, operator, nil, tc.key)
			if got.Contains(tc.name) != tc.want {
				t.Fatalf("%q allowed = %v, want %v", tc.name, got.Contains(tc.name), tc.want)
			}
		})
	}
}

// TestAllowed_MinHashOutput: a 384-bit minimum refuses the SHA-256 names
// of every kind that carries a hash, and leaves names without one.
func TestAllowed_MinHashOutput(t *testing.T) {
	for _, tc := range []struct {
		use     Use
		refused []Name
		kept    []Name
	}{
		{UseEvidenceBindingDigest,
			[]Name{Name(types.HashSHA256), Name(types.HashSHA3_256)},
			[]Name{Name(types.HashSHA384), Name(types.HashSHA512), Name(types.HashSHA3_384), Name(types.HashSHA3_512)}},
		{UseSignedDocument,
			[]Name{Name(types.SigECDSAWithSHA256), Name(types.SigSHA256WithRSA), Name(types.SigSHA256WithRSAPSS)},
			[]Name{Name(types.SigECDSAWithSHA384), Name(types.SigEd25519), Name(types.QuantumAlgorithmMLDSA65)}},
		{UseKeyServiceWrap,
			[]Name{Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAAESKWSHA256)},
			[]Name{Name(types.WrapRSAOAEPSHA384), Name(types.WrapAES256KWP)}},
		{UseKeyReleaseWrap, []Name{suiteP256, suiteHybrid}, []Name{suiteP384}},
	} {
		t.Run(string(tc.use), func(t *testing.T) {
			operator := &Policy{Uses: []UsePolicy{{Use: tc.use, MinHashOutput: 384}}}
			got := mustAllowed(t, tc.use, supportedAll(), operator, nil, nil)
			for _, n := range tc.refused {
				if got.Contains(n) {
					t.Errorf("%q allowed under a 384-bit hash minimum", n)
				}
			}
			for _, n := range tc.kept {
				if !got.Contains(n) {
					t.Errorf("%q refused under a 384-bit hash minimum", n)
				}
			}
		})
	}
}

func TestChoose_DefaultWhenAllowed(t *testing.T) {
	got, err := Choose(UseKeyReleaseWrap, mustAllowed(t, UseKeyReleaseWrap, supportedAll(), nil, nil, nil))
	if err != nil || got != suiteP256 {
		t.Fatalf("Choose = %q, %v; want the default %q", got, err, suiteP256)
	}
}

func TestChoose_DefaultReplacedByStrongest(t *testing.T) {
	for _, tc := range []struct {
		desc    string
		use     Use
		allowed Set
		want    Name
	}{
		{"suite", UseKeyReleaseWrap, NewSet(suiteAES128, suiteP384, suiteX25519), suiteP384},
		{"hash", UseEvidenceBindingDigest,
			NewSet(Name(types.HashSHA256), Name(types.HashSHA384), Name(types.HashSHA3_384)),
			Name(types.HashSHA384)},
		{"signature", UseSignedDocument,
			NewSet(Name(types.SigECDSAWithSHA256), Name(types.QuantumAlgorithmMLDSA87), Name(types.SigEd25519)),
			Name(types.QuantumAlgorithmMLDSA87)},
		{"only weaker names allowed", UseStoredSecret, NewSet(Name(types.AEADAES128GCM)), Name(types.AEADAES128GCM)},
		{"second default before the strongest", UseKeyServiceWrap,
			NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA512)), Name(types.WrapRSAOAEPSHA256)},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := Choose(tc.use, tc.allowed)
			if err != nil {
				t.Fatalf("Choose: %v", err)
			}
			if got != tc.want {
				t.Fatalf("Choose = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestChoose_NothingAllowed(t *testing.T) {
	for _, allowed := range []Set{nil, NewSet(), NewSet(Name(types.HashSHA256))} {
		got, err := Choose(UseKeyReleaseWrap, allowed)
		if !errors.Is(err, ErrNoAllowedAlgorithm) || got != "" {
			t.Fatalf("Choose(%v) = %q, %v; want ErrNoAllowedAlgorithm", allowed, got, err)
		}
	}
	operator := &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP384}}}}
	tenant := &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP256}}}}
	allowed := mustAllowed(t, UseKeyReleaseWrap, supportedAll(), operator, tenant, nil)
	if _, err := Choose(UseKeyReleaseWrap, allowed); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("disjoint operator and tenant: err = %v, want ErrNoAllowedAlgorithm", err)
	}
	if _, err := Choose(Use("no-such-use"), supportedAll()); !errors.Is(err, ErrUnknownUse) {
		t.Fatalf("unknown use: err = %v, want ErrUnknownUse", err)
	}
}

func TestPolicyValidate(t *testing.T) {
	for _, tc := range []struct {
		desc string
		p    *Policy
		want error
	}{
		{"nil policy", nil, nil},
		{"valid", &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP256}, MinStrength: 128}}}, nil},
		{"unknown use", &Policy{Uses: []UsePolicy{{Use: "no-such-use"}}}, ErrUnknownUse},
		{"name of another kind", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, Allowed: []Name{Name(types.HashSHA256)}}}}, ErrUnknownAlgorithm},
		{"retired name of another kind", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret,
			Retired: []Retirement{{Name: "aes-256-gcm"}}}}}, ErrUnknownAlgorithm},
		{"use twice", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret}, {Use: UseStoredSecret}}}, ErrInvalidPolicy},
		{"negative strength", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, MinStrength: -1}}}, ErrInvalidPolicy},
		{"negative RSA modulus", &Policy{Uses: []UsePolicy{{Use: UseKeyServiceWrap, MinRSAModulus: -1}}}, ErrInvalidPolicy},
		{"negative hash output", &Policy{Uses: []UsePolicy{{Use: UseSignedDocument, MinHashOutput: -1}}}, ErrInvalidPolicy},
		{"unknown class", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, RequiredClass: Class(9)}}}, ErrInvalidPolicy},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			err := tc.p.Validate()
			if tc.want == nil {
				if err != nil {
					t.Fatalf("Validate: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("Validate = %v, want %v", err, tc.want)
			}
		})
	}
}
