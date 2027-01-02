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
	"crypto/aes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
)

// kwpAIV is the high half of the RFC 5649 Alternative Initial Value.
var kwpAIV = [4]byte{0xA6, 0x59, 0x59, 0xA6}

// errKWPIntegrity is the one error an unwrap returns for any integrity
// failure, so a caller learns nothing about which check failed.
var errKWPIntegrity = errors.New("imagekey: key unwrap integrity check failed")

// wrapKWP wraps plaintext under kek with AES Key Wrap with Padding
// (RFC 5649).
func wrapKWP(kek, plaintext []byte) ([]byte, error) {
	if len(plaintext) == 0 || uint64(len(plaintext)) > 0xFFFFFFFF {
		return nil, fmt.Errorf("imagekey: key wrap of %d bytes: length out of range", len(plaintext))
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("imagekey: key wrap cipher: %w", err)
	}
	var a [8]byte
	copy(a[:4], kwpAIV[:])
	binary.BigEndian.PutUint32(a[4:], uint32(len(plaintext)))
	padded := make([]byte, (len(plaintext)+7)/8*8)
	copy(padded, plaintext)
	defer clear(padded)

	if len(padded) == 8 {
		out := make([]byte, 16)
		copy(out, a[:])
		copy(out[8:], padded)
		block.Encrypt(out, out)
		return out, nil
	}
	n := len(padded) / 8
	out := make([]byte, 8+len(padded))
	copy(out[8:], padded)
	var b [16]byte
	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {
			copy(b[:8], a[:])
			copy(b[8:], out[8*i:8*i+8])
			block.Encrypt(b[:], b[:])
			t := uint64(n*j + i)
			binary.BigEndian.PutUint64(a[:], binary.BigEndian.Uint64(b[:8])^t)
			copy(out[8*i:8*i+8], b[8:])
		}
	}
	clear(b[:])
	copy(out[:8], a[:])
	return out, nil
}

// unwrapKWP reverses wrapKWP. Any integrity failure returns
// errKWPIntegrity and no plaintext.
func unwrapKWP(kek, wrapped []byte) ([]byte, error) {
	if len(wrapped) < 16 || len(wrapped)%8 != 0 {
		return nil, errKWPIntegrity
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("imagekey: key unwrap cipher: %w", err)
	}
	var a [8]byte
	var p []byte
	if len(wrapped) == 16 {
		var b [16]byte
		block.Decrypt(b[:], wrapped)
		copy(a[:], b[:8])
		p = make([]byte, 8)
		copy(p, b[8:])
		clear(b[:])
	} else {
		n := len(wrapped)/8 - 1
		copy(a[:], wrapped[:8])
		p = make([]byte, 8*n)
		copy(p, wrapped[8:])
		var b [16]byte
		for j := 5; j >= 0; j-- {
			for i := n; i >= 1; i-- {
				t := uint64(n*j + i)
				binary.BigEndian.PutUint64(b[:8], binary.BigEndian.Uint64(a[:])^t)
				copy(b[8:], p[8*(i-1):8*i])
				block.Decrypt(b[:], b[:])
				copy(a[:], b[:8])
				copy(p[8*(i-1):8*i], b[8:])
			}
		}
		clear(b[:])
	}
	mli := int(binary.BigEndian.Uint32(a[4:]))
	ok := subtle.ConstantTimeCompare(a[:4], kwpAIV[:])
	if mli <= len(p)-8 || mli > len(p) {
		ok = 0
	} else {
		var pad byte
		for _, c := range p[mli:] {
			pad |= c
		}
		ok &= subtle.ConstantTimeByteEq(pad, 0)
	}
	if ok != 1 {
		clear(p)
		return nil, errKWPIntegrity
	}
	return p[:mli:mli], nil
}
