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

package sessionbinding

import (
	"bytes"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
)

func TestParams_Encode(t *testing.T) {
	got, err := Params{BindingHash: "SHA-512", TreeHash: DefaultTreeHash}.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if want := []byte("\x00\x07SHA-512\x00\x07SHA-384"); !bytes.Equal(got, want) {
		t.Errorf("Encode = %q, want %q", got, want)
	}
}

func TestParams_RefusesAHashOutsideTheAllowedList(t *testing.T) {
	for _, p := range []Params{
		{},
		{BindingHash: "SHA-512"},
		{TreeHash: "SHA-384"},
		{BindingHash: "SHA-256", TreeHash: "SHA-384"},
		{BindingHash: "SHA-1", TreeHash: "SHA-384"},
		{BindingHash: "sha-512", TreeHash: "SHA-384"},
		{BindingHash: "SHA512", TreeHash: "SHA-384"},
		{BindingHash: "SHA-512", TreeHash: "SHA-1"},
		{BindingHash: "SHA-512", TreeHash: "SHA-384 "},
	} {
		if enc, err := p.Encode(); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) || enc != nil {
			t.Errorf("Encode %+v = %q, %v, want ErrNoAllowedAlgorithm", p, enc, err)
		}
		if d, err := LeafDigest(p, sequence(0, 32), unhex(t, testSPKI), nil); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) || d != nil {
			t.Errorf("LeafDigest %+v = %x, %v, want ErrNoAllowedAlgorithm", p, d, err)
		}
		if d, err := ReportData(p, 1, make([]byte, 48)); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) || d != nil {
			t.Errorf("ReportData %+v = %x, %v, want ErrNoAllowedAlgorithm", p, d, err)
		}
	}
}

// The binding hashes are those key release allows, neither more nor fewer.
func TestParams_BindingHashesAreThoseOfKeyRelease(t *testing.T) {
	nonce := make([]byte, keyrelease.NonceSize)
	for _, name := range []string{"SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SHA3-384", "SHA3-512"} {
		_, here := Params{BindingHash: name, TreeHash: DefaultTreeHash}.Encode()
		_, there := keyrelease.BindingDigest(keyrelease.Params{BindingHash: name}, nonce, unhex(t, testSPKI))
		if (here == nil) != (there == nil) {
			t.Errorf("binding hash %s: this package %v, keyrelease %v", name, here, there)
		}
	}
}
