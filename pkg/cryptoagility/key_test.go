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
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestKeyStrength pins the key ratings of SP 800-57 Part 1 Rev. 5 Table 2.
func TestKeyStrength(t *testing.T) {
	for _, tc := range []struct {
		key  Key
		want int
	}{
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 2048}, 112},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072}, 128},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 4096}, 128},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 7680}, 192},
		{Key{Algorithm: Name(types.AlgorithmRSA), Bits: 15360}, 256},
		{Key{Algorithm: Name(types.AlgorithmAES), Bits: 128}, 128},
		{Key{Algorithm: Name(types.AlgorithmAES), Bits: 192}, 192},
		{Key{Algorithm: Name(types.AlgorithmAES), Bits: 256}, 256},
		{Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP256)}, 128},
		{Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP521)}, 256},
		{Key{Algorithm: Name(types.AlgorithmEd25519)}, 128},
		{Key{Algorithm: Name(types.QuantumAlgorithmMLDSA65)}, 192},
		{Key{Algorithm: Name(types.QuantumAlgorithmMLKEM1024)}, 256},
	} {
		got, err := tc.key.Strength()
		if err != nil || got != tc.want {
			t.Errorf("%+v.Strength() = %d, %v; want %d", tc.key, got, err, tc.want)
		}
	}
	var nilKey *Key
	if _, err := nilKey.Strength(); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("nil key: err = %v, want ErrInvalidKey", err)
	}
}

func TestUsesRSA(t *testing.T) {
	for _, tc := range []struct {
		kind Kind
		name Name
		want bool
	}{
		{KindKeyAlgorithm, Name(types.AlgorithmRSA), true},
		{KindSignature, Name(types.SigSHA256WithRSAPSS), true},
		{KindSignature, "SHA256-RSA-PSS+ML-DSA-65", true},
		{KindSignature, "ECDSA-SHA384+ML-DSA-65", false},
		{KindKeyWrap, Name(types.WrapRSAAESKWSHA256), true},
		{KindKeyWrap, Name(types.WrapAESKWP), false},
		{KindHash, Name(types.HashSHA256), false},
	} {
		if got := usesRSA(tc.kind, tc.name); got != tc.want {
			t.Errorf("usesRSA(%s, %q) = %v, want %v", tc.kind, tc.name, got, tc.want)
		}
	}
}

// TestKeyFromPublic: a public key gives its real parameters, so a 4096-bit
// RSA key under a 3072-bit minimum modulus keeps its RSA names, which a
// call with no key (rated at 2048 bits) does not.
func TestKeyFromPublic(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		pub  any
		want Key
	}{
		{&rsaKey.PublicKey, Key{Algorithm: Name(types.AlgorithmRSA), Bits: 4096}},
		{&ecKey.PublicKey, Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)}},
		{edPub, Key{Algorithm: Name(types.AlgorithmEd25519)}},
	} {
		got, err := KeyFromPublic(tc.pub)
		if err != nil || got.Algorithm != tc.want.Algorithm || got.Bits != tc.want.Bits || got.Curve != tc.want.Curve {
			t.Errorf("KeyFromPublic(%T) = %+v, %v; want %+v", tc.pub, got, err, tc.want)
		}
	}
	if _, err := KeyFromPublic("not a key"); !errors.Is(err, ErrUnknownAlgorithm) {
		t.Errorf("KeyFromPublic(string) error %v, want ErrUnknownAlgorithm", err)
	}
	if _, err := KeyFromPublic(nil); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("KeyFromPublic(nil) error %v, want ErrInvalidKey", err)
	}

	op := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceSignature, MinRSAModulus: 3072}}}
	pss := Name(types.SigSHA256WithRSAPSS)
	key, err := KeyFromPublic(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := mustAllowed(t, UseKeyServiceSignature, supportedAll(), op, nil, key); !got.Contains(pss) {
		t.Errorf("4096-bit key under a 3072-bit minimum: allowed %v lacks %s", sortedNames(got), pss)
	}
	// With no key the modulus is the call's to judge: the name stays in
	// the policy set, since RSA keys that meet the minimum exist.
	if got := mustAllowed(t, UseKeyServiceSignature, supportedAll(), op, nil, nil); !got.Contains(pss) {
		t.Errorf("no key under a 3072-bit minimum: allowed %v lacks %s", sortedNames(got), pss)
	}
}

// TestKeyFromPublic_MLDSA: an ML-DSA public key is rated by its parameter
// set, and a policy evaluated with it allows that ML-DSA name alone.
func TestKeyFromPublic_MLDSA(t *testing.T) {
	supported := NewSet(Name(types.QuantumAlgorithmMLDSA44), Name(types.QuantumAlgorithmMLDSA65),
		Name(types.QuantumAlgorithmMLDSA87), Name(types.SigEd25519))
	for _, tc := range []struct {
		params   mldsa.Parameters
		name     types.QuantumAlgorithm
		strength int
	}{
		{mldsa.MLDSA44(), types.QuantumAlgorithmMLDSA44, 128},
		{mldsa.MLDSA65(), types.QuantumAlgorithmMLDSA65, 192},
		{mldsa.MLDSA87(), types.QuantumAlgorithmMLDSA87, 256},
	} {
		priv, err := mldsa.GenerateKey(tc.params)
		if err != nil {
			t.Fatal(err)
		}
		key, err := KeyFromPublic(priv.PublicKey())
		if err != nil {
			t.Errorf("KeyFromPublic(%s): %v", tc.name, err)
			continue
		}
		if key.Algorithm != Name(tc.name) || key.Bits != 0 || key.Curve != "" || key.Names != nil {
			t.Errorf("KeyFromPublic(%s) = %+v, want only the algorithm", tc.name, key)
		}
		if got, err := key.Strength(); err != nil || got != tc.strength {
			t.Errorf("%s strength = %d, %v; want %d", tc.name, got, err, tc.strength)
		}
		allowed, err := Allowed(UseKeyServiceSignature, supported, nil, nil, key)
		if err != nil || len(allowed) != 1 || !allowed.Contains(Name(tc.name)) {
			t.Errorf("allowed under an %s key = %v, %v; want that name alone", tc.name, allowed, err)
		}
	}
	if _, err := KeyFromPublic((*mldsa.PublicKey)(nil)); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("KeyFromPublic(nil ML-DSA key) error %v, want ErrInvalidKey", err)
	}
}

// TestAllowed_AEADMatchesTheKey: an AEAD is admitted only under an AES key
// of its own size, so a 128-bit key never keeps AES-256-GCM as its
// default, with or without a minimum strength.
func TestAllowed_AEADMatchesTheKey(t *testing.T) {
	supported := NewSet(Name(types.AEADAES128GCM), Name(types.AEADAES192GCM), Name(types.AEADAES256GCM),
		Name(types.AEADChaCha20Poly1305), Name(types.AEADXChaCha20Poly1305))
	for _, c := range []struct {
		key  *Key
		want Name
	}{
		{&Key{Algorithm: Name(types.AlgorithmAES), Bits: 128}, Name(types.AEADAES128GCM)},
		{&Key{Algorithm: Name(types.AlgorithmAES), Bits: 192}, Name(types.AEADAES192GCM)},
		{&Key{Algorithm: Name(types.AlgorithmAES), Bits: 256}, Name(types.AEADAES256GCM)},
	} {
		got, err := Allowed(UseStoredSecret, supported, nil, nil, c.key)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || !got.Contains(c.want) {
			t.Errorf("AES-%d: allowed %v, want only %s", c.key.Bits, got, c.want)
		}
		if name, err := Choose(UseStoredSecret, got, nil, nil, c.key); err != nil || name != c.want {
			t.Errorf("AES-%d: Choose = %q, %v, want %s", c.key.Bits, name, err, c.want)
		}
	}
	got, err := Allowed(UseStoredSecret, supported, nil, nil, &Key{Algorithm: Name(types.AlgorithmEd25519)})
	if err != nil || len(got) != 0 {
		t.Errorf("Ed25519 key: allowed %v, %v, want none", got, err)
	}
}

// TestAllowed_SizedKeyWrapMatchesTheKeySize: AES_256_KWP is made only with
// a 256-bit AES key, while the generic AES_KWP keeps the other sizes.
func TestAllowed_SizedKeyWrapMatchesTheKeySize(t *testing.T) {
	supported := NewSet(Name(types.WrapAESKWP), Name(types.WrapAES256KWP))
	for _, c := range []struct {
		bits int
		want []Name
	}{
		{128, []Name{Name(types.WrapAESKWP)}},
		{192, []Name{Name(types.WrapAESKWP)}},
		{256, []Name{Name(types.WrapAESKWP), Name(types.WrapAES256KWP)}},
	} {
		got, err := Allowed(UseKeyServiceWrap, supported, nil, nil, &Key{Algorithm: Name(types.AlgorithmAES), Bits: c.bits})
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != len(c.want) {
			t.Errorf("AES-%d: allowed %v, want %v", c.bits, got, c.want)
			continue
		}
		for _, n := range c.want {
			if !got.Contains(n) {
				t.Errorf("AES-%d: allowed %v, want %v", c.bits, got, c.want)
			}
		}
	}
}

// TestAllowed_KeyServiceWrapIsOneWrapKeyByIDPerforms: under an RSA key a
// key-service wrap admits RSA-OAEP, which WrapKeyByID performs, and not
// RSA_AES_KEY_WRAP_SHA_256, which it rejects (finding 8 of #3319 round
// 12).
func TestAllowed_KeyServiceWrapIsOneWrapKeyByIDPerforms(t *testing.T) {
	supported := NewSet(Name(types.WrapRSAOAEPSHA256), Name(types.WrapRSAAESKWSHA256))
	got, err := Allowed(UseKeyServiceWrap, supported, nil, nil, &Key{Algorithm: Name(types.AlgorithmRSA), Bits: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got.Contains(Name(types.WrapRSAOAEPSHA256)) {
		t.Errorf("allowed %v, want only %s", got, types.WrapRSAOAEPSHA256)
	}
}

// TestAllowed_ChaCha20KeyRunsItsAEAD: a ChaCha20 key, which the software
// symmetric provider generates for ChaCha20-Poly1305 or
// XChaCha20-Poly1305, admits that AEAD alone, rated at its 256 bits, and
// Choose returns it (finding 8 of #3319 round 13).
func TestAllowed_ChaCha20KeyRunsItsAEAD(t *testing.T) {
	supported := NewSet(Name(types.AEADAES256GCM), Name(types.AEADChaCha20Poly1305), Name(types.AEADXChaCha20Poly1305))
	for _, aead := range []Name{Name(types.AEADChaCha20Poly1305), Name(types.AEADXChaCha20Poly1305)} {
		key := &Key{Algorithm: aead, Bits: 256}
		if bits, err := key.Strength(); err != nil || bits != 256 {
			t.Fatalf("%s key: Strength = %d, %v, want 256", aead, bits, err)
		}
		got, err := Allowed(UseStoredSecret, supported, nil, nil, key)
		if err != nil {
			t.Fatalf("%s key: Allowed: %v", aead, err)
		}
		if len(got) != 1 || !got.Contains(aead) {
			t.Errorf("%s key: allowed %v, want only %s", aead, got, aead)
		}
		if name, err := Choose(UseStoredSecret, got, nil, nil, key); err != nil || name != aead {
			t.Errorf("%s key: Choose = %q, %v, want %s", aead, name, err, aead)
		}
	}
	if _, err := (&Key{Algorithm: Name(types.AEADChaCha20Poly1305), Bits: 128}).Strength(); !errors.Is(err, ErrInvalidKey) {
		t.Errorf("128-bit ChaCha20 key: Strength error %v, want ErrInvalidKey", err)
	}
}

// TestAllowed_KeylessKeyServiceWrapIsOneWrapKeyByIDPerforms: with no key,
// a key-service wrap allow-list of RSA_AES_KEY_WRAP_SHA_256 alone, which
// WrapKeyByID never performs, leaves nothing allowed and nothing chosen,
// as a keyed call does (finding 9 of #3319 round 13).
func TestAllowed_KeylessKeyServiceWrapIsOneWrapKeyByIDPerforms(t *testing.T) {
	supported := NewSet()
	for _, id := range Identifiers() {
		if id.Kind == KindKeyWrap {
			supported[id.Name] = struct{}{}
		}
	}
	policy := &Policy{Uses: []UsePolicy{{Use: UseKeyServiceWrap, Allowed: []Name{Name(types.WrapRSAAESKWSHA256)}}}}
	got, err := Allowed(UseKeyServiceWrap, supported, nil, policy, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("keyless allowed %v, want none", got)
	}
	if name, err := Choose(UseKeyServiceWrap, NewSet(Name(types.WrapRSAAESKWSHA256)), nil, policy, nil); !errors.Is(err, ErrNoAllowedAlgorithm) {
		t.Errorf("keyless Choose = %q, %v, want ErrNoAllowedAlgorithm", name, err)
	}
	all, err := Allowed(UseKeyServiceWrap, supported, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if all.Contains(Name(types.WrapRSAAESKWSHA256)) || !all.Contains(Name(types.WrapRSAOAEPSHA256)) {
		t.Errorf("keyless allowed %v, want RSA-OAEP and not RSA_AES_KEY_WRAP_SHA_256", all)
	}
}

// TestAllowed_CertificateKeyAndCurveMatchTheKey: a certificate key
// algorithm or curve policy evaluated with a key admits only the key's own
// algorithm and curve, never an unrelated one.
func TestAllowed_CertificateKeyAndCurveMatchTheKey(t *testing.T) {
	algs := NewSet(Name(types.AlgorithmRSA), Name(types.AlgorithmECDSA), Name(types.AlgorithmEd25519),
		Name(types.QuantumAlgorithmMLDSA65))
	curves := NewSet(Name(types.CurveP256), Name(types.CurveP384), Name(types.CurveP521), Name(types.CurveEd25519))
	p384 := &Key{Algorithm: Name(types.AlgorithmECDSA), Curve: Name(types.CurveP384)}
	ed := &Key{Algorithm: Name(types.AlgorithmEd25519)}
	rsaKey := &Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072}
	for _, c := range []struct {
		desc      string
		use       Use
		supported Set
		key       *Key
		want      []Name
	}{
		{"ECDSA P-384 key algorithm", UseUnitCertificateKey, algs, p384, []Name{Name(types.AlgorithmECDSA)}},
		{"Ed25519 key algorithm", UseUnitCertificateKey, algs, ed, []Name{Name(types.AlgorithmEd25519)}},
		{"RSA key algorithm", UseUnitCertificateKey, algs, rsaKey, []Name{Name(types.AlgorithmRSA)}},
		{"ECDSA P-384 curve", UseUnitCertificateCurve, curves, p384, []Name{Name(types.CurveP384)}},
		{"Ed25519 curve", UseUnitCertificateCurve, curves, ed, []Name{Name(types.CurveEd25519)}},
		{"RSA has no curve", UseUnitCertificateCurve, curves, rsaKey, nil},
		{"RSA with a leftover P-256 curve has no curve", UseUnitCertificateCurve, curves,
			&Key{Algorithm: Name(types.AlgorithmRSA), Bits: 3072, Curve: Name(types.CurveP256)}, nil},
	} {
		got, err := Allowed(c.use, c.supported, nil, nil, c.key)
		if err != nil {
			t.Fatalf("%s: Allowed: %v", c.desc, err)
		}
		if len(got) != len(c.want) {
			t.Errorf("%s: allowed %v, want %v", c.desc, got, c.want)
			continue
		}
		for _, n := range c.want {
			if !got.Contains(n) {
				t.Errorf("%s: allowed %v, want %v", c.desc, got, c.want)
			}
		}
	}
}
