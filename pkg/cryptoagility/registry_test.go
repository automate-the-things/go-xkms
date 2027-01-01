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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestRegistryMap_RoundTrip(t *testing.T) {
	entries := RegistryEntries()
	if len(entries) == 0 {
		t.Fatal("empty registry mapping table")
	}
	type fwd struct {
		r Registry
		k Kind
		n Name
	}
	type rev struct {
		r Registry
		k Kind
		v string
	}
	seenName := map[fwd]bool{}
	seenValue := map[rev]bool{}
	registries := map[Registry]bool{}
	for _, e := range entries {
		registries[e.Registry] = true
		if _, err := Lookup(e.Kind, e.Name); err != nil {
			t.Errorf("%s %s entry names %q outside the identifier table: %v", e.Registry, e.Kind, e.Name, err)
		}
		if e.Value == "" {
			t.Errorf("%s %s %q has an empty value", e.Registry, e.Kind, e.Name)
		}
		if seenName[fwd{e.Registry, e.Kind, e.Name}] {
			t.Errorf("%s %s %q mapped twice", e.Registry, e.Kind, e.Name)
		}
		// The AKP key type is the one value several names share.
		akp := e.Kind == KindKeyAlgorithm &&
			(e.Registry == RegistryJOSE && e.Value == "AKP" || e.Registry == RegistryCOSE && e.Value == "7")
		if seenValue[rev{e.Registry, e.Kind, e.Value}] && !akp {
			t.Errorf("%s %s value %q mapped twice", e.Registry, e.Kind, e.Value)
		}
		seenName[fwd{e.Registry, e.Kind, e.Name}] = true
		seenValue[rev{e.Registry, e.Kind, e.Value}] = true

		v, err := ToRegistry(e.Registry, e.Kind, e.Name)
		if err != nil || v != e.Value {
			t.Errorf("ToRegistry(%s, %s, %q) = %q, %v; want %q", e.Registry, e.Kind, e.Name, v, err, e.Value)
		}
		if akp {
			continue // TestRegistry_AKPKeyType
		}
		n, err := FromRegistry(e.Registry, e.Kind, e.Value)
		if err != nil || n != e.Name {
			t.Errorf("FromRegistry(%s, %s, %q) = %q, %v; want %q", e.Registry, e.Kind, e.Value, n, err, e.Name)
		}
	}
	for _, r := range []Registry{RegistryJOSE, RegistryCOSE, RegistryX509, RegistryTLS, RegistryTPM, RegistryLUKS2} {
		if !registries[r] {
			t.Errorf("registry %s has no entry", r)
		}
	}
}

func TestRegistryMap_KnownValues(t *testing.T) {
	for _, tc := range []struct {
		r     Registry
		k     Kind
		n     Name
		value string
	}{
		{RegistryJOSE, KindSignature, Name(types.SigECDSAWithSHA384), "ES384"},
		{RegistryJOSE, KindSignature, Name(types.SigSHA256WithRSAPSS), "PS256"},
		{RegistryJOSE, KindAEAD, Name(types.AEADAES256GCM), "A256GCM"},
		{RegistryCOSE, KindSignature, Name(types.SigECDSAWithSHA256), "-7"},
		{RegistryCOSE, KindSignature, Name(types.SigEd25519), "-8"},
		{RegistryCOSE, KindSignature, Name(types.QuantumAlgorithmMLDSA65), "-49"},
		{RegistryCOSE, KindAEAD, Name(types.AEADChaCha20Poly1305), "24"},
		{RegistryX509, KindSignature, Name(types.QuantumAlgorithmMLDSA65), "2.16.840.1.101.3.4.3.18"},
		{RegistryX509, KindSignature, Name(types.SigECDSAWithSHA384), "1.2.840.10045.4.3.3"},
		{RegistryX509, KindCurve, Name(types.CurveP384), "1.3.132.0.34"},
		{RegistryTLS, KindSignature, Name(types.SigECDSAWithSHA256), "0x0403"},
		{RegistryTLS, KindCurve, Name(types.CurveX25519), "0x001D"},
		{RegistryTPM, KindHash, Name(types.HashSHA256), "0x000B"},
		{RegistryTPM, KindCurve, Name(types.CurveP256), "0x0003"},
		{RegistryLUKS2, KindHash, Name(types.HashSHA512), "sha512"},
	} {
		v, err := ToRegistry(tc.r, tc.k, tc.n)
		if err != nil || v != tc.value {
			t.Errorf("ToRegistry(%s, %s, %q) = %q, %v; want %q", tc.r, tc.k, tc.n, v, err, tc.value)
		}
	}
}

func TestRegistryMap_UnknownRefused(t *testing.T) {
	for _, tc := range []struct {
		r Registry
		k Kind
		n Name
	}{
		{RegistryJOSE, KindSignature, "ECDSA-SHA1"},
		{RegistryJOSE, KindSignature, "ecdsa-sha384"},
		{RegistryJOSE, KindHash, Name(types.HashSHA256)},
		{RegistryLUKS2, KindSignature, Name(types.SigEd25519)},
		{Registry("PGP"), KindHash, Name(types.HashSHA256)},
	} {
		if _, err := ToRegistry(tc.r, tc.k, tc.n); !errors.Is(err, ErrNoRegistryMapping) {
			t.Errorf("ToRegistry(%s, %s, %q) err = %v, want ErrNoRegistryMapping", tc.r, tc.k, tc.n, err)
		}
	}
	for _, tc := range []struct {
		r Registry
		k Kind
		v string
	}{
		{RegistryJOSE, KindSignature, "es384"},
		{RegistryJOSE, KindSignature, "none"},
		{RegistryCOSE, KindSignature, "-7 "},
		{RegistryTPM, KindHash, "0x000b"},
		{RegistryLUKS2, KindHash, "SHA512"},
		{RegistryCOSE, KindAEAD, "-7"},
	} {
		if _, err := FromRegistry(tc.r, tc.k, tc.v); !errors.Is(err, ErrNoRegistryMapping) {
			t.Errorf("FromRegistry(%s, %s, %q) err = %v, want ErrNoRegistryMapping", tc.r, tc.k, tc.v, err)
		}
	}
}

// TestRegistry_AKPKeyType: the three ML-DSA names map to the one AKP key
// type of JOSE and COSE. The key type alone names no algorithm, so the
// reverse lookup refuses it and the key's "alg" gives the name back.
func TestRegistry_AKPKeyType(t *testing.T) {
	for _, tc := range []struct {
		r   Registry
		kty string
	}{
		{RegistryJOSE, "AKP"},
		{RegistryCOSE, "7"},
	} {
		for _, name := range []Name{
			Name(types.QuantumAlgorithmMLDSA44),
			Name(types.QuantumAlgorithmMLDSA65),
			Name(types.QuantumAlgorithmMLDSA87),
		} {
			kty, err := ToRegistry(tc.r, KindKeyAlgorithm, name)
			if err != nil || kty != tc.kty {
				t.Errorf("ToRegistry(%s, %s, %q) = %q, %v; want %q", tc.r, KindKeyAlgorithm, name, kty, err, tc.kty)
			}
			alg, err := ToRegistry(tc.r, KindSignature, name)
			if err != nil {
				t.Errorf("ToRegistry(%s, %s, %q): %v", tc.r, KindSignature, name, err)
				continue
			}
			back, err := FromRegistry(tc.r, KindSignature, alg)
			if err != nil || back != name {
				t.Errorf("FromRegistry(%s, %s, %q) = %q, %v; want %q", tc.r, KindSignature, alg, back, err, name)
			}
		}
		if n, err := FromRegistry(tc.r, KindKeyAlgorithm, tc.kty); !errors.Is(err, ErrNoRegistryMapping) {
			t.Errorf("FromRegistry(%s, %s, %q) = %q, %v; want ErrNoRegistryMapping", tc.r, KindKeyAlgorithm, tc.kty, n, err)
		}
	}
}
