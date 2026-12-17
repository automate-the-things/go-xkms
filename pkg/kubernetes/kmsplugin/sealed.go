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

//go:build kubernetes

package kmsplugin

import "fmt"

const (
	// MaxCiphertextSize is the KMS v2 limit on a ciphertext: it must be
	// shorter.
	MaxCiphertextSize = 1024

	// formatV1 is the first byte of every ciphertext this plugin writes.
	formatV1 byte = 1

	// nonceModeDefault and nonceModeRandom encode go-xkms's GCM nonce mode:
	// "" for a nonce Seal took as a parameter, "random" for one FIPS-only
	// mode drew inside the AEAD. Decrypt needs it to rebuild the same AEAD.
	nonceModeDefault byte = 0
	nonceModeRandom  byte = 1

	// tagSize is the only tag length the plugin writes or reads: the full
	// 16 bytes of AES-GCM and Poly1305.
	tagSize = 16

	// The nonce lengths of the AEADs go-xkms offers: 12 bytes for AES-GCM
	// and ChaCha20-Poly1305, 24 for XChaCha20-Poly1305.
	nonceSize   = 12
	xNonceSize  = 24
	headerBytes = 3 // format, nonce mode, nonce length

	// additionalDataLabel starts the additional data of every seal. The
	// format byte and the nonce mode follow it, so neither changes without
	// the seal failing (go-xkms reads the nonce mode only in FIPS-only
	// mode), then the key name, so bytes sealed under one key open under no
	// other.
	additionalDataLabel = "go-xkms kubernetes-kms-plugin\x00"
)

// sealed is one ciphertext: the format byte, the nonce mode, the nonce,
// the tag, then the sealed bytes. Encoded:
//
//	format (1) | nonce mode (1) | nonce length (1) | nonce | tag length (1) | tag | sealed bytes
type sealed struct {
	nonceMode byte
	nonce     []byte
	tag       []byte
	body      []byte
}

// marshal encodes the ciphertext, refusing a field the format does not
// allow and a result that reaches the KMS v2 limit.
func (s sealed) marshal() ([]byte, error) {
	if err := s.check(); err != nil {
		return nil, err
	}
	n := headerBytes + len(s.nonce) + 1 + len(s.tag) + len(s.body)
	if n >= MaxCiphertextSize {
		return nil, fmt.Errorf("%w: the ciphertext would be %d bytes, the limit is under %d", ErrLimit, n, MaxCiphertextSize)
	}
	b := make([]byte, 0, n)
	b = append(b, formatV1, s.nonceMode, byte(len(s.nonce)))
	b = append(b, s.nonce...)
	b = append(b, byte(len(s.tag)))
	b = append(b, s.tag...)
	b = append(b, s.body...)
	return b, nil
}

// parseSealed decodes a ciphertext strictly: the known format, a known
// nonce mode, a nonce and tag of the lengths the AEADs use, and sealed
// bytes after them.
func parseSealed(b []byte) (sealed, error) {
	if len(b) >= MaxCiphertextSize {
		return sealed{}, fmt.Errorf("%w: the ciphertext is %d bytes, the limit is under %d", ErrLimit, len(b), MaxCiphertextSize)
	}
	if len(b) < headerBytes {
		return sealed{}, fmt.Errorf("%w: %d bytes, shorter than the header", ErrMalformedCiphertext, len(b))
	}
	if b[0] != formatV1 {
		return sealed{}, fmt.Errorf("%w: unknown format %d", ErrMalformedCiphertext, b[0])
	}
	s := sealed{nonceMode: b[1]}
	rest := b[headerBytes:]
	nonceLen := int(b[2])
	if len(rest) < nonceLen+1 {
		return sealed{}, fmt.Errorf("%w: truncated nonce", ErrMalformedCiphertext)
	}
	s.nonce, rest = rest[:nonceLen], rest[nonceLen:]
	tagLen := int(rest[0])
	rest = rest[1:]
	if len(rest) < tagLen {
		return sealed{}, fmt.Errorf("%w: truncated tag", ErrMalformedCiphertext)
	}
	s.tag, s.body = rest[:tagLen], rest[tagLen:]
	if err := s.check(); err != nil {
		return sealed{}, err
	}
	return s, nil
}

// check refuses a field the format does not allow.
func (s sealed) check() error {
	switch s.nonceMode {
	case nonceModeDefault, nonceModeRandom:
	default:
		return fmt.Errorf("%w: unknown nonce mode %d", ErrMalformedCiphertext, s.nonceMode)
	}
	if len(s.nonce) != nonceSize && len(s.nonce) != xNonceSize {
		return fmt.Errorf("%w: a %d-byte nonce", ErrMalformedCiphertext, len(s.nonce))
	}
	if len(s.tag) != tagSize {
		return fmt.Errorf("%w: a %d-byte tag", ErrMalformedCiphertext, len(s.tag))
	}
	if len(s.body) == 0 {
		return fmt.Errorf("%w: no sealed bytes", ErrMalformedCiphertext)
	}
	return nil
}

// nonceModeByte encodes go-xkms's GCM nonce mode.
func nonceModeByte(mode string) (byte, error) {
	switch mode {
	case "":
		return nonceModeDefault, nil
	case "random":
		return nonceModeRandom, nil
	default:
		return 0, fmt.Errorf("%w: unknown GCM nonce mode %q", ErrKeyService, mode)
	}
}

// nonceModeString decodes a nonce mode byte that check accepted.
func nonceModeString(b byte) string {
	if b == nonceModeRandom {
		return "random"
	}
	return ""
}

// additionalData is the additional data of a seal under the named key
// with the given nonce mode: the label, the format byte, the nonce mode,
// then the key name.
func additionalData(keyName string, nonceMode byte) []byte {
	ad := make([]byte, 0, len(additionalDataLabel)+2+len(keyName))
	ad = append(ad, additionalDataLabel...)
	ad = append(ad, formatV1, nonceMode)
	return append(ad, keyName...)
}
