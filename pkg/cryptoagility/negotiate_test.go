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

func TestNegotiate_FirstAllowed(t *testing.T) {
	p256 := Name("DHKEM-P-256/HKDF-SHA-256/AES-256-GCM")
	hybrid := Name("DHKEM-P-256+ML-KEM-768/HKDF-SHA-256/AES-256-GCM")
	for _, tc := range []struct {
		desc    string
		offer   []Name
		allowed Set
		want    Name
	}{
		{
			"offer order wins over allowed order",
			[]Name{Name(types.SigSHA256WithRSA), Name(types.SigECDSAWithSHA384), Name(types.SigEd25519)},
			NewSet(Name(types.SigEd25519), Name(types.SigECDSAWithSHA384)),
			Name(types.SigECDSAWithSHA384),
		},
		{
			"first entry allowed",
			[]Name{Name(types.HashSHA512), Name(types.HashSHA384)},
			NewSet(Name(types.HashSHA384), Name(types.HashSHA512)),
			Name(types.HashSHA512),
		},
		{
			"last entry allowed",
			[]Name{Name(types.AEADChaCha20Poly1305), Name(types.AEADAES128GCM), Name(types.AEADAES256GCM)},
			NewSet(Name(types.AEADAES256GCM)),
			Name(types.AEADAES256GCM),
		},
		{
			"suite and hybrid names",
			[]Name{hybrid, p256},
			NewSet(p256, hybrid),
			hybrid,
		},
		{
			"duplicate offer entries",
			[]Name{Name(types.HashSHA256), Name(types.HashSHA256)},
			NewSet(Name(types.HashSHA256)),
			Name(types.HashSHA256),
		},
	} {
		got, err := Negotiate(tc.offer, tc.allowed)
		if err != nil {
			t.Errorf("%s: Negotiate: %v", tc.desc, err)
			continue
		}
		if got != tc.want {
			t.Errorf("%s: Negotiate = %q, want %q", tc.desc, got, tc.want)
		}
	}
}

func TestNegotiate_NoCommonName(t *testing.T) {
	for _, tc := range []struct {
		desc    string
		offer   []Name
		allowed Set
	}{
		{"disjoint", []Name{Name(types.HashSHA256)}, NewSet(Name(types.HashSHA384))},
		{"case differs", []Name{"sha-384"}, NewSet(Name(types.HashSHA384))},
		{"empty offer", nil, NewSet(Name(types.HashSHA384))},
		{"empty allowed set", []Name{Name(types.HashSHA384)}, NewSet()},
		{"nil allowed set", []Name{Name(types.HashSHA384)}, nil},
	} {
		got, err := Negotiate(tc.offer, tc.allowed)
		if !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("%s: err = %v, want ErrNoAllowedAlgorithm", tc.desc, err)
		}
		if got != "" {
			t.Errorf("%s: Negotiate = %q, want empty", tc.desc, got)
		}
	}
}

func TestSet(t *testing.T) {
	s := NewSet(Name(types.HashSHA256), Name(types.HashSHA384))
	if !s.Contains(Name(types.HashSHA256)) || !s.Contains(Name(types.HashSHA384)) {
		t.Error("set lost a member")
	}
	if s.Contains(Name(types.HashSHA512)) || s.Contains("sha-256") {
		t.Error("set holds a name it was not given")
	}
	var nilSet Set
	if nilSet.Contains(Name(types.HashSHA256)) {
		t.Error("nil set contains a name")
	}
}

func TestErrors_Distinct(t *testing.T) {
	all := []error{ErrNoAllowedAlgorithm, ErrAlgorithmRetired, ErrUnknownAlgorithm, ErrMalformedName, ErrNoRegistryMapping}
	for i, a := range all {
		if a == nil || a.Error() == "" {
			t.Fatalf("error %d is empty", i)
		}
		for j, b := range all {
			if i != j && errors.Is(a, b) {
				t.Errorf("%v is %v", a, b)
			}
		}
	}
}
