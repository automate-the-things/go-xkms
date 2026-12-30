// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package placement

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

func TestBinding(t *testing.T) {
	document := []byte("document")
	d256, d384, d512 := sha256.Sum256(document), sha512.Sum384(document), sha512.Sum512(document)
	// message is the bound message, its two lengths written out by hand.
	message := func(size byte, digest []byte) []byte {
		return bytes.Join([][]byte{[]byte("xkms-placement-v1"), {0, 32}, testNonce, {0, size}, digest}, nil)
	}
	w256, w384, w512 := sha256.Sum256(message(32, d256[:])), sha512.Sum384(message(48, d384[:])), sha512.Sum512(message(64, d512[:]))
	for name, want := range map[string][]byte{"SHA-256": w256[:], "SHA-384": w384[:], "SHA-512": w512[:]} {
		got, err := Binding(name, testNonce, document)
		if err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s: binding = %x, want %x", name, got, want)
		}
	}
}

func TestBinding_Refusals(t *testing.T) {
	tests := []struct {
		name            string
		hash            string
		nonce, document []byte
		want            error
	}{
		{"no hash", "", testNonce, []byte("d"), cryptoagility.ErrNoAllowedAlgorithm},
		{"SHA-1", "SHA-1", testNonce, []byte("d"), cryptoagility.ErrNoAllowedAlgorithm},
		{"no nonce", "SHA-512", nil, []byte("d"), ErrMalformed},
		{"nonce over its length field", "SHA-512", make([]byte, 1<<16), []byte("d"), ErrMalformed},
		{"no document", "SHA-512", testNonce, nil, ErrMalformed},
		{"oversized document", "SHA-512", testNonce, make([]byte, maxDocumentSize+1), ErrMalformed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Binding(tt.hash, tt.nonce, tt.document)
			if !errors.Is(err, tt.want) || got != nil {
				t.Errorf("Binding = %x, %v, want %v", got, err, tt.want)
			}
		})
	}
}
