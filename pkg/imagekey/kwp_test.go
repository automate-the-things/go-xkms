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

package imagekey

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestKWPVectors checks wrapKWP and unwrapKWP against the RFC 5649
// section 6 test vectors (one multi-block, one single-block).
func TestKWPVectors(t *testing.T) {
	kek := mustHex(t, "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")
	for _, v := range []struct{ name, key, wrapped string }{
		{"20 bytes", "c37b7e6492584340bed12207808941155068f738", "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a"},
		{"7 bytes", "466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"},
	} {
		t.Run(v.name, func(t *testing.T) {
			key, want := mustHex(t, v.key), mustHex(t, v.wrapped)
			got, err := wrapKWP(kek, key)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("wrap = %x, want %x", got, want)
			}
			back, err := unwrapKWP(kek, want)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(back, key) {
				t.Fatalf("unwrap = %x, want %x", back, key)
			}
		})
	}
}

// TestKWPRefusesTamperAndWrongKey drives every integrity refusal.
func TestKWPRefusesTamperAndWrongKey(t *testing.T) {
	kek := bytes.Repeat([]byte{1}, 32)
	other := bytes.Repeat([]byte{2}, 32)
	for _, n := range []int{1, 8, 9, 32, 100} {
		wrapped, err := wrapKWP(kek, bytes.Repeat([]byte{7}, n))
		if err != nil {
			t.Fatal(err)
		}
		tampered := bytes.Clone(wrapped)
		tampered[len(tampered)-1] ^= 1
		for name, c := range map[string]struct {
			kek, wrapped []byte
		}{
			"tampered":  {kek, tampered},
			"wrong key": {other, wrapped},
			"truncated": {kek, wrapped[:len(wrapped)-8]},
			"odd size":  {kek, wrapped[:len(wrapped)-1]},
		} {
			p, err := unwrapKWP(c.kek, c.wrapped)
			if !errors.Is(err, errKWPIntegrity) || p != nil {
				t.Errorf("n=%d %s: got %x, %v; want integrity refusal", n, name, p, err)
			}
		}
	}
	if _, err := wrapKWP(kek, nil); err == nil {
		t.Error("wrap of an empty key accepted")
	}
	if _, err := wrapKWP([]byte{1, 2, 3}, []byte{1}); err == nil {
		t.Error("wrap under a 3-byte key accepted")
	}
}
