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
	"strings"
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
	for _, id := range slices.Concat(Identifiers(), FormatIdentifiers()) {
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

// TestAllowed_MinHashOutput: a minimum hash output drops the hashes, the
// signatures over a digest and the suites whose hash is shorter, and leaves
// a name that names no hash.
func TestAllowed_MinHashOutput(t *testing.T) {
	op := &Policy{Uses: []UsePolicy{{Use: UseEvidenceBindingDigest, MinHashOutput: 384}}}
	got := mustAllowed(t, UseEvidenceBindingDigest, supportedAll(), op, nil, nil)
	if got.Contains(Name(types.HashSHA256)) || !got.Contains(Name(types.HashSHA384)) || !got.Contains(Name(types.HashSHA512)) {
		t.Errorf("hashes = %v, want SHA-384 and longer only", sortedNames(got))
	}

	op = &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinHashOutput: 384}}}
	got = mustAllowed(t, UseKeyServiceSignature, supportedAll(), op, nil, nil)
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

// TestAllowed_MinHashOutputLUKS2Cipher: aes-cbc-essiv:sha256 names
// SHA-256, so a minimum hash output above 256 bits drops it; AES-XTS
// names no hash and stays.
func TestAllowed_MinHashOutputLUKS2Cipher(t *testing.T) {
	if out, ok := HashOutput(KindLUKS2Cipher, "aes-cbc-essiv:sha256"); !ok || out != 256 {
		t.Errorf("HashOutput(aes-cbc-essiv:sha256) = %d, %v, want 256, true", out, ok)
	}
	supported := NewSet("aes-xts-plain64", "aes-cbc-essiv:sha256")
	op := &Policy{Uses: []UsePolicy{{Use: UseLUKS2Cipher, MinHashOutput: 384}}}
	got := mustAllowed(t, UseLUKS2Cipher, supported, op, nil, nil)
	if got.Contains("aes-cbc-essiv:sha256") || !got.Contains("aes-xts-plain64") {
		t.Errorf("LUKS2 ciphers under a 384-bit hash minimum = %v, want aes-xts-plain64 only", sortedNames(got))
	}
	op = &Policy{Uses: []UsePolicy{{Use: UseLUKS2Cipher, MinHashOutput: 256}}}
	if got := mustAllowed(t, UseLUKS2Cipher, supported, op, nil, nil); !got.Contains("aes-cbc-essiv:sha256") {
		t.Errorf("LUKS2 ciphers under a 256-bit hash minimum = %v, want aes-cbc-essiv:sha256", sortedNames(got))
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
		{KindHash, Name(types.HashSHA384), 384, true},
		{KindHash, Name(types.HashSHA3_256), 256, true},
		{KindSignature, Name(types.SigECDSAWithSHA256), 256, true},
		{KindSignature, Name(types.SigSHA512WithRSAPSS), 512, true},
		{KindSignature, Name(types.QuantumAlgorithmMLDSA65), 0, false},
		{KindKeyWrap, Name(types.WrapRSAOAEPSHA512), 512, true},
		{KindKeyWrap, Name(types.WrapAES256KWP), 0, false},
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
	op := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinRSAModulus: 3072}}}
	tn := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinRSAModulus: 4096}}}
	for _, tc := range []struct {
		name   string
		use    Use
		bits   int
		op, tn *Policy
		want   bool
	}{
		{"no policy", UseKeyServiceSignature, 1024, nil, nil, true},
		{"operator floor met", UseKeyServiceSignature, 3072, op, nil, true},
		{"under the operator floor", UseKeyServiceSignature, 2048, op, nil, false},
		{"under the tenant floor", UseKeyServiceSignature, 3072, op, tn, false},
		{"both met", UseKeyServiceSignature, 4096, op, tn, true},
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
			up := UsePolicy{Use: UseKeyServiceSignature}
			f(&up, v)
			if err := (&Policy{Uses: []UsePolicy{up}}).Validate(); !errors.Is(err, ErrInvalidPolicy) {
				t.Errorf("minimum %d = %d: err = %v, want ErrInvalidPolicy", i, v, err)
			}
		}
		for _, v := range []int{0, MaxPolicyBits} {
			up := UsePolicy{Use: UseKeyServiceSignature}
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
			&Key{Names: NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA512)),
				Algorithm: Name(types.AlgorithmRSA), Bits: 2048},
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

// TestAllowed_ChannelKeyExchangeRequiredClass: a policy that requires the
// hybrid class for a channel's key exchange leaves the hybrid groups only,
// whichever side sets it, and the default is one of them.
func TestAllowed_ChannelKeyExchangeRequiredClass(t *testing.T) {
	policy := func(class Class) *Policy {
		return &Policy{Uses: []UsePolicy{{Use: UseChannelKeyExchange, RequiredClass: class}}}
	}
	hybrid := []Name{"SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519MLKEM768"}
	for _, tc := range []struct {
		desc             string
		operator, tenant *Policy
		want             []Name
	}{
		{"operator requires hybrid", policy(ClassHybrid), nil, hybrid},
		{"tenant requires hybrid", nil, policy(ClassHybrid), hybrid},
		{"operator requires post-quantum", policy(ClassPostQuantum), nil, []Name{"MLKEM1024"}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got := mustAllowed(t, UseChannelKeyExchange, supportedAll(), tc.operator, tc.tenant, nil)
			if !slices.Equal(sortedNames(got), tc.want) {
				t.Fatalf("allowed = %v, want %v", sortedNames(got), tc.want)
			}
			def, err := Choose(UseChannelKeyExchange, got, tc.operator, tc.tenant, nil)
			if err != nil || !slices.Contains(tc.want, def) {
				t.Errorf("Choose = %q, %v; want one of %v", def, err, tc.want)
			}
		})
	}
	classical := NewSet(Name(types.CurveX25519), Name(types.CurveP256), Name(types.CurveP384), Name(types.CurveP521))
	if got := mustAllowed(t, UseChannelKeyExchange, classical, policy(ClassHybrid), nil, nil); len(got) != 0 {
		t.Errorf("a build with classical groups only: allowed = %v, want none", sortedNames(got))
	}
}

func TestAllowed_UnknownUse(t *testing.T) {
	if _, err := Allowed(Use("no-such-use"), supportedAll(), nil, nil, nil); !errors.Is(err, ErrUnknownUse) {
		t.Fatalf("err = %v, want ErrUnknownUse", err)
	}
}

// TestAllowed_InvalidPolicyRefused: an invalid operator or tenant policy
// is an error, never a set computed from part of it. A use listed twice
// with a permissive first entry must not hide the later retirement.
func TestAllowed_InvalidPolicyRefused(t *testing.T) {
	dup := &Policy{Uses: []UsePolicy{
		{Use: UseStoredSecret},
		{Use: UseStoredSecret, Retired: []Retirement{{Name: Name(types.AEADAES256GCM)}}},
	}}
	badClass := &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, RequiredClass: Class(9)}}}
	badName := &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, Allowed: []Name{Name(types.HashSHA256)}}}}
	for _, tc := range []struct {
		desc             string
		operator, tenant *Policy
		want             error
	}{
		{"operator use twice", dup, nil, ErrInvalidPolicy},
		{"tenant use twice", nil, dup, ErrInvalidPolicy},
		{"operator unknown class", badClass, nil, ErrInvalidPolicy},
		{"tenant name of another kind", nil, badName, ErrUnknownAlgorithm},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := Allowed(UseStoredSecret, supportedAll(), tc.operator, tc.tenant, nil)
			if !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("Allowed = %v, %v; want nil, %v", sortedNames(got), err, tc.want)
			}
		})
	}
}

// TestAllowed_KeyParameters: the policy limits the key actually used, not
// only the name. AES_256_KWP is rated 256 bits by name, but under a
// 128-bit AES key it is as strong as the key; an RSA name is held to the
// key's modulus; a name is held to the output of the hash it uses.
func TestAllowed_KeyParameters(t *testing.T) {
	supported := supportedAll()
	kwp := Name(types.WrapAES256KWP)
	aesNames := NewSet(kwp, Name(types.WrapAESKWP))
	min256 := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceWrap, MinStrength: 256}}}
	rsa3072 := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceWrap, MinRSAModulus: 3072}}}
	rsaNames := NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA384))
	hash384 := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinHashOutput: 384}}}
	for _, tc := range []struct {
		desc     string
		use      Use
		operator *Policy
		tenant   *Policy
		key      *Key
		want     []Name
	}{
		{"128-bit AES key under a 256-bit minimum admits nothing", UseKeyServiceWrap, min256, nil,
			&Key{Names: aesNames, Algorithm: Name(types.AlgorithmAES), Bits: 128}, []Name{}},
		{"tenant minimum also holds the key", UseKeyServiceWrap, nil, min256,
			&Key{Names: aesNames, Algorithm: Name(types.AlgorithmAES), Bits: 128}, []Name{}},
		{"256-bit AES key under a 256-bit minimum keeps AES_256_KWP and AES_KWP at its size", UseKeyServiceWrap, min256, nil,
			&Key{Names: aesNames, Algorithm: Name(types.AlgorithmAES), Bits: 256}, []Name{kwp, Name(types.WrapAESKWP)}},
		{"no key: the RSA modulus is left to the call's key; a wrap WrapKeyByID never performs stays out",
			UseKeyServiceWrap, rsa3072, nil, nil,
			[]Name{kwp, Name(types.WrapAESKWP), Name(types.WrapAESGCM), Name(types.WrapRSAOAEPSHA256),
				Name(types.WrapRSAOAEPSHA384), Name(types.WrapRSAOAEPSHA512)}},
		{"2048-bit RSA key under a 3072-bit minimum", UseKeyServiceWrap, rsa3072, nil,
			&Key{Names: rsaNames, Algorithm: Name(types.AlgorithmRSA), Bits: 2048}, []Name{}},
		{"4096-bit RSA key under a 3072-bit minimum", UseKeyServiceWrap, rsa3072, nil,
			&Key{Names: rsaNames, Algorithm: Name(types.AlgorithmRSA), Bits: 4096},
			[]Name{Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA384)}},
		{"ECDSA P-256 key under a 192-bit minimum", UseKeyServiceSignature,
			&Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinStrength: 192}}}, nil,
			&Key{Names: NewSet(Name(types.SigECDSAWithSHA384), Name(types.SigECDSAWithSHA512)),
				Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP256)}, []Name{}},
		{"minimum hash output", UseKeyServiceSignature, hash384, nil,
			&Key{Names: NewSet(Name(types.SigECDSAWithSHA256), Name(types.SigECDSAWithSHA384),
				Name(types.QuantumAlgorithmMLDSA65)),
				Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)},
			[]Name{Name(types.SigECDSAWithSHA384)}},
		{"minimum hash output holds a suite's KDF", UseKeyReleaseWrap,
			&Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, MinHashOutput: 384}}}, nil, nil,
			[]Name{suiteP384}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got := mustAllowed(t, tc.use, supported, tc.operator, tc.tenant, tc.key)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(sortedNames(got), want) {
				t.Fatalf("allowed = %v, want %v", sortedNames(got), want)
			}
		})
	}
}

// TestAllowed_RSAKeyRatedByModulus: an RSA name under an RSA key is rated
// by the key, so a 3072-bit key meets a 128-bit minimum with a SHA-256 or
// stronger digest, and a 2048-bit key does not.
func TestAllowed_RSAKeyRatedByModulus(t *testing.T) {
	op := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinStrength: 128}}}
	pss := Name(types.SigSHA256WithRSAPSS)
	for _, tc := range []struct {
		bits int
		want bool
	}{{2048, false}, {3072, true}, {7680, true}} {
		key := &Key{Algorithm: Name(types.AlgorithmRSA), Bits: tc.bits}
		allowed := mustAllowed(t, UseKeyServiceSignature, supportedAll(), op, nil, key)
		if allowed.Contains(pss) != tc.want {
			t.Errorf("RSA %d: %s allowed = %v, want %v", tc.bits, pss, allowed.Contains(pss), tc.want)
		}
	}
	// SHA-256 bounds the signature at 128 bits whatever the modulus.
	op.Uses[0].MinStrength = 192
	key := &Key{Algorithm: Name(types.AlgorithmRSA), Bits: 7680}
	allowed := mustAllowed(t, UseKeyServiceSignature, supportedAll(), op, nil, key)
	if allowed.Contains(pss) || !allowed.Contains(Name(types.SigSHA384WithRSAPSS)) {
		t.Errorf("RSA 7680 at 192 bits: allowed %v", sortedNames(allowed))
	}
}

// TestAllowed_RSAPolicySetHoldsEveryKeyedSet: with no key an RSA name is
// rated at the strength the largest supported modulus (4096 bits,
// types.ValidateRSAKeySize) reaches, so the policy set holds every name a
// keyed call admits under any supported RSA key, and the key only narrows
// it; no RSA name passes a minimum no supported key can meet, and a
// digest still bounds an RSA signature.
func TestAllowed_RSAPolicySetHoldsEveryKeyedSet(t *testing.T) {
	for _, u := range []Use{UseKeyServiceSignature, UseServiceAccountToken, UseCertificateIssuerSignature,
		UseUnitCertificateKey, UseKeyServiceWrap} {
		for _, minimum := range []int{112, 128, 192, 256} {
			op := &Policy{Uses: []UsePolicy{{Use: u, MinStrength: minimum}}}
			keyless := mustAllowed(t, u, supportedAll(), op, nil, nil)
			for _, modulus := range []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096} {
				key := &Key{Algorithm: Name(types.AlgorithmRSA), Bits: modulus}
				for n := range mustAllowed(t, u, supportedAll(), op, nil, key) {
					if !keyless.Contains(n) {
						t.Errorf("%s at %d bits: RSA %d admits %s, the policy set omits it", u, minimum, modulus, n)
					}
				}
			}
			if minimum > 128 {
				for n := range keyless {
					if kind, err := u.KindOf(n); err == nil && usesRSA(kind, n) && !strings.Contains(string(n), hybridSeparator) {
						t.Errorf("%s at %d bits: the policy set admits %s, no supported RSA key reaches it", u, minimum, n)
					}
				}
			}
		}
	}
	op := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinStrength: 128}}}
	keyless := mustAllowed(t, UseKeyServiceSignature, supportedAll(), op, nil, nil)
	if !keyless.Contains(Name(types.SigSHA256WithRSAPSS)) || !keyless.Contains(Name(types.SigSHA384WithRSAPSS)) {
		t.Errorf("no key at 128 bits: allowed %v", sortedNames(keyless))
	}
}

// TestAllowed_RSAHybridRatedByStrongerHalf: a hybrid signature pair with
// an RSA classical half is rated half by half and keeps the stronger, as
// Strength rates it: RSA-PSS with ML-DSA-65 meets a 192-bit minimum the
// RSA half alone cannot, and RSA-PSS with ML-DSA-44 does not.
func TestAllowed_RSAHybridRatedByStrongerHalf(t *testing.T) {
	mldsa65 := Name("SHA256-RSA-PSS+ML-DSA-65")
	mldsa44 := Name("SHA256-RSA-PSS+ML-DSA-44")
	for _, n := range []Name{mldsa65, mldsa44} {
		if bits, err := achievableRSAStrength(KindSignature, n); err != nil {
			t.Fatalf("achievableRSAStrength(%s): %v", n, err)
		} else if want, _ := Strength(KindSignature, n); bits != want {
			t.Errorf("achievableRSAStrength(%s) = %d, want %d", n, bits, want)
		}
	}
	supported := NewSet(mldsa65, mldsa44, Name(types.SigSHA256WithRSAPSS))
	op := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinStrength: 192}}}
	allowed := mustAllowed(t, UseKeyServiceSignature, supported, op, nil, nil)
	if !allowed.Contains(mldsa65) || allowed.Contains(mldsa44) || allowed.Contains(Name(types.SigSHA256WithRSAPSS)) {
		t.Errorf("no key at 192 bits: allowed %v, want only %s", sortedNames(allowed), mldsa65)
	}
	// The RSA half is still rated by the key: under a 2048-bit key the
	// ML-DSA-44 pair keeps ML-DSA-44's 128 bits.
	if bits, err := rsaKeyedStrength(KindSignature, mldsa44, 112); err != nil || bits != 128 {
		t.Errorf("rsaKeyedStrength(%s, 112) = %d, %v, want 128", mldsa44, bits, err)
	}
}

// TestAllowed_KeyAlgorithmRatedByKey: a generic key algorithm name (ECDSA,
// AES) is rated by the call's key of that algorithm, not at the weakest
// parameters the name covers, so a P-384 ECDSA key meets a 192-bit minimum
// and a P-256 one does not; Choose ranks it at the key's strength.
func TestAllowed_KeyAlgorithmRatedByKey(t *testing.T) {
	ecdsa := Name(types.AlgorithmECDSA)
	op := &Policy{Uses: []UsePolicy{{Use: UseUnitCertificateKey, MinStrength: 192}}}
	for _, tc := range []struct {
		curve types.EllipticCurve
		want  bool
	}{{types.CurveP256, false}, {types.CurveP384, true}, {types.CurveP521, true}} {
		key := &Key{Algorithm: ecdsa, Curve: Name(tc.curve)}
		allowed := mustAllowed(t, UseUnitCertificateKey, supportedAll(), op, nil, key)
		if allowed.Contains(ecdsa) != tc.want {
			t.Errorf("ECDSA %s key at 192 bits: %s allowed = %v, want %v", tc.curve, ecdsa, allowed.Contains(ecdsa), tc.want)
		}
		if !tc.want {
			continue
		}
		if got, err := Choose(UseUnitCertificateKey, allowed, op, nil, key); err != nil || got != ecdsa {
			t.Errorf("ECDSA %s key at 192 bits: Choose = %q, %v, want %s", tc.curve, got, err, ecdsa)
		}
	}
	// The policy set (no key) holds what a keyed call admits.
	if keyless := mustAllowed(t, UseUnitCertificateKey, supportedAll(), op, nil, nil); !keyless.Contains(ecdsa) {
		t.Errorf("no key at 192 bits: allowed %v lacks %s", sortedNames(keyless), ecdsa)
	}
}

func TestAllowed_AESWrapRatedByKey(t *testing.T) {
	op := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceWrap, MinStrength: 192}}}
	for _, name := range []Name{Name(types.WrapAESKWP), Name(types.WrapAESGCM)} {
		for _, tc := range []struct {
			bits int
			want bool
		}{{types.AESKeySize128, false}, {types.AESKeySize192, true}, {types.AESKeySize256, true}} {
			key := &Key{Algorithm: Name(types.AlgorithmAES), Bits: tc.bits}
			allowed := mustAllowed(t, UseKeyServiceWrap, NewSet(name), op, nil, key)
			if allowed.Contains(name) != tc.want {
				t.Errorf("AES-%d key at 192 bits: %s allowed = %v, want %v", tc.bits, name, allowed.Contains(name), tc.want)
			}
		}
		// The policy set (no key) holds what a keyed call admits.
		if keyless := mustAllowed(t, UseKeyServiceWrap, NewSet(name), op, nil, nil); !keyless.Contains(name) {
			t.Errorf("no key at 192 bits: allowed %v lacks %s", sortedNames(keyless), name)
		}
	}
}

// TestAllowed_RSANameNeedsRSAKey: a name that uses an RSA key is not
// allowed under a key of another algorithm.
func TestAllowed_RSANameNeedsRSAKey(t *testing.T) {
	key := &Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)}
	allowed := mustAllowed(t, UseKeyServiceSignature, supportedAll(), nil, nil, key)
	for n := range allowed {
		if usesRSA(KindSignature, n) {
			t.Errorf("%s allowed under an ECDSA key", n)
		}
	}
	if !allowed.Contains(Name(types.SigECDSAWithSHA384)) {
		t.Errorf("ECDSA-SHA384 not allowed under an ECDSA key: %v", sortedNames(allowed))
	}
}

// TestAllowed_KeyCompatibleEveryUse: under a key, a signature, key wrap or
// suite name is allowed only when it is used with the key's algorithm, for
// a use whose default is a name as for one whose default is the key's.
func TestAllowed_KeyCompatibleEveryUse(t *testing.T) {
	ecdsa384 := &Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)}
	aes256 := &Key{Algorithm: Name(types.AlgorithmAES), Bits: 256}
	for _, tc := range []struct {
		desc string
		use  Use
		key  *Key
		want []Name
	}{
		{"key service signature under ECDSA", UseKeyServiceSignature, ecdsa384, []Name{
			Name(types.SigECDSAWithSHA256), Name(types.SigECDSAWithSHA384), Name(types.SigECDSAWithSHA512)}},
		// The token signer makes RS256, ES256, ES384 and ES512 only, each
		// ECDSA one on its own curve.
		{"service-account token under ML-DSA-65", UseServiceAccountToken,
			&Key{Algorithm: Name(types.QuantumAlgorithmMLDSA65)}, nil},
		{"service-account token under ECDSA P-384", UseServiceAccountToken, ecdsa384,
			[]Name{Name(types.SigECDSAWithSHA384)}},
		{"service-account token under RSA", UseServiceAccountToken,
			&Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072}, []Name{Name(types.SigSHA256WithRSA)}},
		{"key-service wrap under AES", UseKeyServiceWrap, aes256, []Name{
			Name(types.WrapAESKWP), Name(types.WrapAES256KWP), Name(types.WrapAESGCM)}},
		{"key-release suite under ECDSA P-384", UseKeyReleaseWrap, ecdsa384, []Name{suiteP384}},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got := mustAllowed(t, tc.use, supportedAll(), nil, nil, tc.key)
			want := slices.Clone(tc.want)
			slices.Sort(want)
			if !slices.Equal(sortedNames(got), want) {
				t.Fatalf("allowed = %v, want %v", sortedNames(got), want)
			}
		})
	}
}

// TestChoose_FormatDefaultOnlyWhenAllowed: the format's own default is
// taken only when it is in the set Allowed computes, key parameters
// included: under a 128-bit AES key it misses a 192-bit minimum, though
// its own rating (256 bits) meets it.
func TestChoose_FormatDefaultOnlyWhenAllowed(t *testing.T) {
	op := &Policy{Uses: []UsePolicy{{Use: UseImageLayerCipher, MinStrength: 192}}}
	if _, err := Choose(UseImageLayerCipher, mustAllowed(t, UseImageLayerCipher, supportedAll(), op, nil, nil),
		op, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Fatalf("no key: Choose error %v, want ErrFormatDefault", err)
	}
	key := &Key{Algorithm: Name(types.AlgorithmAES), Bits: 128}
	allowed := mustAllowed(t, UseImageLayerCipher, supportedAll(), op, nil, key)
	got, err := Choose(UseImageLayerCipher, allowed, op, nil, key)
	if errors.Is(err, ErrFormatDefault) || !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("128-bit key: Choose = %q, %v; want ErrNoAllowedAlgorithm", got, err)
	}
	// A name of the given set that Allowed would not admit is not chosen.
	listed := &Policy{Uses: []UsePolicy{{Use: UseStoredSecret, Allowed: []Name{Name(types.AEADAES128GCM)}}}}
	got, err = Choose(UseStoredSecret, supportedAll(), listed, nil, nil)
	if err != nil || got != Name(types.AEADAES128GCM) {
		t.Fatalf("Choose = %q, %v; want %s", got, err, types.AEADAES128GCM)
	}
}

// TestChoose_RanksByEffectiveStrength: under a 7680-bit RSA key a
// signature is rated by the key and its digest, so one with a SHA-384 or
// SHA-512 digest (192 bits) outranks one with SHA-256 (128 bits), which
// the names' own ratings do not tell apart.
func TestChoose_RanksByEffectiveStrength(t *testing.T) {
	key := &Key{Algorithm: Name(types.AlgorithmRSA), Bits: 7680}
	allowed := mustAllowed(t, UseKeyServiceSignature, supportedAll(), nil, nil, key)
	got, err := Choose(UseKeyServiceSignature, allowed, nil, nil, key)
	if err != nil {
		t.Fatal(err)
	}
	strong := NewSet(Name(types.SigSHA384WithRSA), Name(types.SigSHA384WithRSAPSS),
		Name(types.SigSHA512WithRSA), Name(types.SigSHA512WithRSAPSS))
	if !strong.Contains(got) {
		t.Fatalf("Choose = %q, want a SHA-384 or SHA-512 RSA signature", got)
	}
}

// TestAllowed_KeyUnrated: a key whose parameters cannot be rated is an
// error, never a set that ignores the key.
func TestAllowed_KeyUnrated(t *testing.T) {
	for _, tc := range []struct {
		key  *Key
		want error
	}{
		{&Key{Algorithm: Name(types.AlgorithmAES), Bits: 64}, ErrInvalidKey},
		{&Key{Algorithm: Name(types.AlgorithmRSA), Bits: 1024}, ErrInvalidKey},
		{&Key{Algorithm: Name(types.AlgorithmECDSA)}, ErrInvalidKey},
		{&Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveX25519)}, ErrInvalidKey},
		{&Key{Algorithm: "DSA"}, ErrUnknownAlgorithm},
	} {
		got, err := Allowed(UseKeyServiceWrap, supportedAll(), nil, nil, tc.key)
		if !errors.Is(err, tc.want) || got != nil {
			t.Errorf("Allowed(key %+v) = %v, %v; want nil, %v", *tc.key, sortedNames(got), err, tc.want)
		}
	}
}

func TestChoose_DefaultWhenAllowed(t *testing.T) {
	classical := &Policy{DefaultClass: ClassClassical}
	got, err := Choose(UseKeyReleaseWrap, mustAllowed(t, UseKeyReleaseWrap, supportedAll(), classical, nil, nil), classical, nil, nil)
	if err != nil || got != suiteP256 {
		t.Fatalf("Choose = %q, %v; want the default %q", got, err, suiteP256)
	}
	// A build with no hybrid suite keeps the default with no policy.
	got, err = Choose(UseKeyReleaseWrap, NewSet(suiteP256, suiteP384, suiteX25519, suiteAES128), nil, nil, nil)
	if err != nil || got != suiteP256 {
		t.Fatalf("Choose without a hybrid suite = %q, %v; want the default %q", got, err, suiteP256)
	}
}

// Names of the three classes a signature use can take.
const (
	sigClassical   = Name(types.SigECDSAWithSHA384)
	sigClassical2  = Name(types.SigEd25519)
	sigPostQuantum = Name(types.QuantumAlgorithmMLDSA65)
	sigPQStrongest = Name(types.QuantumAlgorithmMLDSA87)
)

var sigEveryClass = NewSet(sigClassical, sigClassical2, sigPostQuantum, sigPQStrongest, ecdsaMLDSAPair)

// chooseCase is one call of Choose for a use, whose allowed set is computed
// under the same policies.
type chooseCase struct {
	desc             string
	use              Use
	supported        Set
	operator, tenant *Policy
	want             Name
}

func runChooseCases(t *testing.T, cases []chooseCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			allowed := mustAllowed(t, tc.use, tc.supported, tc.operator, tc.tenant, nil)
			got, err := Choose(tc.use, allowed, tc.operator, tc.tenant, nil)
			if err != nil || got != tc.want {
				t.Fatalf("Choose = %q, %v; want %q", got, err, tc.want)
			}
		})
	}
}

// TestPolicy_UnsetDefaultClassIsHybrid: where neither policy sets a class a
// use takes a hybrid name, and a use with none keeps the default it has.
func TestPolicy_UnsetDefaultClassIsHybrid(t *testing.T) {
	limits := &Policy{Uses: []UsePolicy{{Use: UseSignedDocument, MinStrength: 128}}}
	runChooseCases(t, []chooseCase{
		{"no policy", UseSignedDocument, sigEveryClass, nil, nil, ecdsaMLDSAPair},
		{"empty policies", UseSignedDocument, sigEveryClass, &Policy{}, &Policy{}, ecdsaMLDSAPair},
		{"policies that set no class", UseSignedDocument, sigEveryClass, limits, limits, ecdsaMLDSAPair},
		{"a suite", UseKeyReleaseWrap, NewSet(suiteP256, suiteHybrid), nil, nil, suiteHybrid},
		{"no hybrid name in the build", UseSignedDocument, NewSet(sigClassical, sigPQStrongest), nil, nil, sigClassical},
		{"a kind with no class", UseStoredSecret, supportedAll(), nil, nil, Name(types.AEADAES256GCM)},
	})
}

func TestChoose_DefaultClassOfTheDeployment(t *testing.T) {
	class := func(c Class) *Policy { return &Policy{DefaultClass: c} }
	runChooseCases(t, []chooseCase{
		{"classical", UseSignedDocument, sigEveryClass, class(ClassClassical), nil, sigClassical},
		{"post-quantum", UseSignedDocument, sigEveryClass, class(ClassPostQuantum), nil, sigPQStrongest},
		{"hybrid", UseSignedDocument, sigEveryClass, class(ClassHybrid), nil, ecdsaMLDSAPair},
		{"a tenant policy that sets no class", UseSignedDocument, sigEveryClass, class(ClassClassical), &Policy{}, sigClassical},
		{"another class than the use's own default", UseAccessTokenSignature, sigEveryClass, class(ClassClassical), nil, sigClassical},
		{"a use of one class keeps it", UseServiceAccountToken, NewSet(Name(types.SigECDSAWithSHA256)), class(ClassPostQuantum), nil, Name(types.SigECDSAWithSHA256)},
		{"a use whose names have no class", UseMeasurementLogDigest, supportedAll(), class(ClassPostQuantum), nil, Name(types.HashSHA384)},
	})
}

// TestChoose_TenantsClassWithinTheOperators: the tenant's class comes before
// the deployment's, and never brings a name the operator does not allow,
// also when the operator narrows after the tenant's policy was written.
func TestChoose_TenantsClassWithinTheOperators(t *testing.T) {
	tenant := &Policy{DefaultClass: ClassClassical}
	runChooseCases(t, []chooseCase{
		{"over the deployment's", UseSignedDocument, sigEveryClass, &Policy{DefaultClass: ClassPostQuantum}, tenant, sigClassical},
		{"where the operator sets none", UseSignedDocument, sigEveryClass, nil, tenant, sigClassical},
		{"over the class the operator sets for the use", UseSignedDocument, sigEveryClass,
			&Policy{Uses: []UsePolicy{{Use: UseSignedDocument, Class: ClassPostQuantum}}}, tenant, sigClassical},
		{"within the operator's allow-list", UseSignedDocument, sigEveryClass,
			&Policy{Uses: []UsePolicy{{Use: UseSignedDocument, Allowed: []Name{sigClassical2, ecdsaMLDSAPair}}}}, tenant, sigClassical2},
		{"a class the operator came to require", UseSignedDocument, sigEveryClass,
			&Policy{Uses: []UsePolicy{{Use: UseSignedDocument, RequiredClass: ClassHybrid}}}, tenant, ecdsaMLDSAPair},
	})
}

func TestChoose_ClassAndDefaultOfOneUse(t *testing.T) {
	one := func(up UsePolicy) *Policy {
		up.Use = UseSignedDocument
		return &Policy{DefaultClass: ClassHybrid, Uses: []UsePolicy{up}}
	}
	postQuantum := one(UsePolicy{Class: ClassPostQuantum, Default: sigPostQuantum})
	runChooseCases(t, []chooseCase{
		{"the class of the use", UseSignedDocument, sigEveryClass, one(UsePolicy{Class: ClassClassical}), nil, sigClassical},
		{"another use keeps the default class", UseSeedSignature, sigEveryClass, one(UsePolicy{Class: ClassClassical}), nil, ecdsaMLDSAPair},
		{"the default within the class", UseSignedDocument, sigEveryClass, postQuantum, nil, sigPostQuantum},
		{"the tenant's default before the operator's", UseSignedDocument, sigEveryClass, postQuantum,
			one(UsePolicy{Class: ClassPostQuantum, Default: sigPQStrongest}), sigPQStrongest},
		{"the operator's default within the tenant's class", UseSignedDocument, sigEveryClass,
			one(UsePolicy{Default: sigClassical2}), &Policy{DefaultClass: ClassClassical}, sigClassical2},
		{"a default outside the class that applies", UseSignedDocument, sigEveryClass, one(UsePolicy{Default: sigClassical2}), nil, ecdsaMLDSAPair},
		{"a default the policy retires", UseSignedDocument, sigEveryClass,
			one(UsePolicy{Class: ClassPostQuantum, Default: sigPostQuantum, Retired: []Retirement{{Name: sigPostQuantum}}}), nil, sigPQStrongest},
		{"a default of a use with no class", UseStoredSecret, supportedAll(),
			&Policy{Uses: []UsePolicy{{Use: UseStoredSecret, Default: Name(types.AEADChaCha20Poly1305)}}}, nil, Name(types.AEADChaCha20Poly1305)},
		{"a default before the format's own", UseLUKS2KeySize, NewSet("256", "512"),
			&Policy{Uses: []UsePolicy{{Use: UseLUKS2KeySize, Default: "256"}}}, nil, "256"},
	})
	format := &Policy{Uses: []UsePolicy{{Use: UseLUKS2KeySize, Default: "512"}}}
	if _, err := Choose(UseLUKS2KeySize, NewSet("256", "512"), format, nil, nil); !errors.Is(err, ErrFormatDefault) {
		t.Fatalf("the format's own value set as the default: err = %v, want ErrFormatDefault", err)
	}
}

// TestChoose_ExcludedDefaultGivesTheStrongest: a default a policy sets that
// is outside the allowed set gives way to the strongest allowed name, not to
// the default the use has without a policy.
func TestChoose_ExcludedDefaultGivesTheStrongest(t *testing.T) {
	sha256, sha384, sha512 := Name(types.HashSHA256), Name(types.HashSHA384), Name(types.HashSHA512)
	digest := func(def Name, allowed ...Name) *Policy {
		return &Policy{Uses: []UsePolicy{{Use: UseMeasurementLogDigest, Allowed: allowed, Default: def}}}
	}
	runChooseCases(t, []chooseCase{
		{"no default set", UseMeasurementLogDigest, supportedAll(), digest("", sha384, sha512), nil, sha384},
		{"outside the allow-list", UseMeasurementLogDigest, supportedAll(), digest(sha256, sha384, sha512), nil, sha512},
		{"not supported", UseMeasurementLogDigest, NewSet(sha384, sha512), digest(sha256), nil, sha512},
		{"excluded by the other policy", UseMeasurementLogDigest, supportedAll(), digest("", sha384, sha512), digest(sha256), sha512},
		{"the operator's stands in for the tenant's", UseMeasurementLogDigest, supportedAll(), digest(sha384, sha384, sha512), digest(sha256), sha384},
		{"within the class that applies", UseSignedDocument, NewSet(sigClassical, sigPostQuantum, sigPQStrongest),
			&Policy{DefaultClass: ClassPostQuantum, Uses: []UsePolicy{{Use: UseSignedDocument, Default: sigClassical2}}}, nil, sigPQStrongest},
	})
	// The identifiers of every kind a use names are rated, so an excluded
	// default never leaves a use with allowed names and no choice.
	for _, tc := range []struct {
		use  Use
		def  Name
		left Name
	}{
		{UseLUKS2KDF, "pbkdf2", "argon2i"},
		{UseLUKS2Integrity, "hmac(sha256)", "hmac(sha512)"},
		{UseLUKS2Cipher, "aes-gcm-random", "aes-cbc-essiv:sha256"},
	} {
		policy := &Policy{Uses: []UsePolicy{{Use: tc.use, Default: tc.def}}}
		if got, err := Choose(tc.use, NewSet(tc.left), policy, nil, nil); err != nil || got != tc.left {
			t.Errorf("%s: Choose = %q, %v; want %q", tc.use, got, err, tc.left)
		}
	}
}

func TestPolicyValidate_ClassAndDefault(t *testing.T) {
	use := func(up UsePolicy) *Policy {
		up.Use = UseSignedDocument
		return &Policy{Uses: []UsePolicy{up}}
	}
	for _, tc := range []struct {
		desc   string
		policy *Policy
		want   error
	}{
		{"every field", &Policy{DefaultClass: ClassClassical, Uses: use(UsePolicy{
			RequiredClass: ClassHybrid, Class: ClassHybrid, Default: ecdsaMLDSAPair}).Uses}, nil},
		{"default class below the range", &Policy{DefaultClass: -1}, ErrInvalidPolicy},
		{"default class above the range", &Policy{DefaultClass: ClassHybrid + 1}, ErrInvalidPolicy},
		{"class out of range", use(UsePolicy{Class: ClassHybrid + 1}), ErrInvalidPolicy},
		{"class against the required one", use(UsePolicy{Class: ClassClassical, RequiredClass: ClassHybrid}), ErrInvalidPolicy},
		{"default of another class", use(UsePolicy{Class: ClassHybrid, Default: sigClassical}), ErrInvalidPolicy},
		{"default against the required class", use(UsePolicy{RequiredClass: ClassHybrid, Default: sigClassical}), ErrInvalidPolicy},
		{"default of another kind", use(UsePolicy{Default: Name(types.HashSHA256)}), ErrUnknownAlgorithm},
	} {
		if err := tc.policy.Validate(); !errors.Is(err, tc.want) {
			t.Errorf("%s: Validate = %v, want %v", tc.desc, err, tc.want)
		}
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
		{"signature", UseKeyServiceSignature,
			NewSet(Name(types.SigECDSAWithSHA256), Name(types.QuantumAlgorithmMLDSA87), Name(types.SigEd25519)),
			Name(types.QuantumAlgorithmMLDSA87)},
		{"only weaker names allowed", UseStoredSecret, NewSet(Name(types.AEADAES128GCM)), Name(types.AEADAES128GCM)},
		{"second default before the strongest", UseKeyServiceWrap,
			NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAOAEPSHA512)), Name(types.WrapRSAOAEPSHA256)},
	} {
		t.Run(tc.desc, func(t *testing.T) {
			got, err := Choose(tc.use, tc.allowed, nil, nil, nil)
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
		got, err := Choose(UseKeyReleaseWrap, allowed, nil, nil, nil)
		if !errors.Is(err, ErrNoAllowedAlgorithm) || got != "" {
			t.Fatalf("Choose(%v) = %q, %v; want ErrNoAllowedAlgorithm", allowed, got, err)
		}
	}
	operator := &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP384}}}}
	tenant := &Policy{Uses: []UsePolicy{{Use: UseKeyReleaseWrap, Allowed: []Name{suiteP256}}}}
	allowed := mustAllowed(t, UseKeyReleaseWrap, supportedAll(), operator, tenant, nil)
	if _, err := Choose(UseKeyReleaseWrap, allowed, operator, tenant, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Fatalf("disjoint operator and tenant: err = %v, want ErrNoAllowedAlgorithm", err)
	}
	if _, err := Choose(Use("no-such-use"), supportedAll(), nil, nil, nil); !errors.Is(err, ErrUnknownUse) {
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
		{"negative hash output", &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinHashOutput: -1}}}, ErrInvalidPolicy},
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
