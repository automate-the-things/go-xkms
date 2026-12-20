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

func mustAllowed(t *testing.T, use Use, supported Set, operator, tenant *Policy, key Set) Set {
	t.Helper()
	got, err := Allowed(use, supported, operator, tenant, key)
	if err != nil {
		t.Fatalf("Allowed(%s): %v", use, err)
	}
	return got
}

// TestAllowed_MinHashOutput: a minimum hash output drops the hashes, the
// signatures over a digest and the suites whose hash is shorter, and leaves
// a name that names no hash.
func TestAllowed_MinHashOutput(t *testing.T) {
	op := &Policy{Uses: []UsePolicy{{Use: UseEvidenceBindingDigest, MinHashOutput: 384}}}
	got := mustAllowed(t, UseEvidenceBindingDigest, supportedAll(), op, nil, nil)
	if got.Contains(Name(types.HashSHA256)) || !got.Contains(Name(types.HashSHA384)) || !got.Contains(Name(types.HashSHA512)) {
		t.Errorf("hashes = %v, want SHA-384 and longer only", sortedNames(got))
	}

	op = &Policy{Uses: []UsePolicy{{Use: UseSignedDocument, MinHashOutput: 384}}}
	got = mustAllowed(t, UseSignedDocument, supportedAll(), op, nil, nil)
	for _, n := range []Name{Name(types.SigECDSAWithSHA256), Name(types.SigSHA256WithRSAPSS), Name(types.SigSHA256WithRSA)} {
		if got.Contains(n) {
			t.Errorf("%s allowed under a 384-bit hash minimum", n)
		}
	}
	for _, n := range []Name{Name(types.SigECDSAWithSHA384), Name(types.SigSHA512WithRSAPSS), Name(types.SigEd25519)} {
		if !got.Contains(n) {
			t.Errorf("%s refused under a 384-bit hash minimum", n)
		}
	}

	// The tenant's minimum narrows too.
	tn := &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, MinHashOutput: 384}}}
	got = mustAllowed(t, UseKeyReleaseWrap, supportedAll(), nil, tn, nil)
	if got.Contains(suiteP256) || !got.Contains(suiteP384) {
		t.Errorf("suites = %v, want the HKDF-SHA-384 suite and not the HKDF-SHA-256 one", sortedNames(got))
	}
}

// TestHashOutput names the hash of each kind of name, and no hash for a name
// without one.
func TestHashOutput(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name Name
		bits int
		ok   bool
	}{
		{KindHash, Name(types.HashSHA3_384), 384, true},
		{KindSignature, Name(types.SigSHA512WithRSA), 512, true},
		{KindSignature, "ECDSA-SHA384+ML-DSA-65", 384, true},
		{KindKeyWrap, Name(types.WrapRSAOAEPSHA256), 256, true},
		{KindSuite, suiteP384, 384, true},
		{KindSignature, Name(types.SigEd25519), 0, false},
		{KindAEAD, Name(types.AEADAES256GCM), 0, false},
		{KindSuite, "not a suite", 0, false},
	} {
		bits, ok := HashOutput(tc.kind, tc.name)
		if bits != tc.bits || ok != tc.ok {
			t.Errorf("HashOutput(%s, %q) = %d, %v; want %d, %v", tc.kind, tc.name, bits, ok, tc.bits, tc.ok)
		}
	}
}

// TestRSAModulusPermitted: an RSA key under either policy's minimum modulus
// is refused; no policy, or a use the policy does not list, sets none.
func TestRSAModulusPermitted(t *testing.T) {
	op := &Policy{Uses: []UsePolicy{{Use: UseSignedDocument, MinRSAModulus: 3072}}}
	tn := &Policy{Uses: []UsePolicy{{Use: UseSignedDocument, MinRSAModulus: 4096}}}
	for _, tc := range []struct {
		name   string
		use    Use
		bits   int
		op, tn *Policy
		want   bool
	}{
		{"no policy", UseSignedDocument, 1024, nil, nil, true},
		{"operator floor met", UseSignedDocument, 3072, op, nil, true},
		{"under the operator floor", UseSignedDocument, 2048, op, nil, false},
		{"under the tenant floor", UseSignedDocument, 3072, op, tn, false},
		{"both met", UseSignedDocument, 4096, op, tn, true},
		{"use not listed", UseServiceAccountToken, 2048, op, tn, true},
	} {
		got, err := RSAModulusPermitted(tc.use, tc.bits, tc.op, tc.tn)
		if err != nil || got != tc.want {
			t.Errorf("%s: RSAModulusPermitted = %v, %v; want %v", tc.name, got, err, tc.want)
		}
	}
	if _, err := RSAModulusPermitted("no-such-use", 4096, nil, nil); !errors.Is(err, ErrUnknownUse) {
		t.Errorf("unknown use: err = %v, want ErrUnknownUse", err)
	}
}

// TestValidate_MinimaInRange: every minimum is refused below zero and above
// MaxPolicyBits, and accepted at both ends.
func TestValidate_MinimaInRange(t *testing.T) {
	set := []func(*UsePolicy, int){
		func(up *UsePolicy, v int) { up.MinStrength = v },
		func(up *UsePolicy, v int) { up.MinRSAModulus = v },
		func(up *UsePolicy, v int) { up.MinHashOutput = v },
	}
	for i, f := range set {
		for _, v := range []int{-1, MaxPolicyBits + 1} {
			up := UsePolicy{Use: UseSignedDocument}
			f(&up, v)
			if err := (&Policy{Uses: []UsePolicy{up}}).Validate(); !errors.Is(err, ErrInvalidPolicy) {
				t.Errorf("minimum %d = %d: err = %v, want ErrInvalidPolicy", i, v, err)
			}
		}
		for _, v := range []int{0, MaxPolicyBits} {
			up := UsePolicy{Use: UseSignedDocument}
			f(&up, v)
			if err := (&Policy{Uses: []UsePolicy{up}}).Validate(); err != nil {
				t.Errorf("minimum %d = %d: %v", i, v, err)
			}
		}
	}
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
		key      Set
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
			NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA512)),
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
		{"strength above the largest minimum", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, MinStrength: MaxPolicyBits + 1}}}, ErrInvalidPolicy},
		{"largest strength", &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, MinStrength: MaxPolicyBits}}}, nil},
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
