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

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"k8s.io/kms/pkg/service"
)

func TestSealed_RoundTrip(t *testing.T) {
	t.Run("format", func(t *testing.T) {
		for _, in := range []sealed{
			{nonce: bytes.Repeat([]byte{1}, 12), tag: bytes.Repeat([]byte{2}, 16), body: []byte{3, 4, 5}},
			{nonceMode: nonceModeRandom, nonce: bytes.Repeat([]byte{6}, 12), tag: bytes.Repeat([]byte{7}, 16), body: []byte{8}},
			{nonce: bytes.Repeat([]byte{9}, 24), tag: bytes.Repeat([]byte{10}, 16), body: bytes.Repeat([]byte{11}, 32)},
		} {
			b, err := in.marshal()
			if err != nil {
				t.Fatalf("marshal %+v: %v", in, err)
			}
			if b[0] != formatV1 {
				t.Fatalf("format byte = %d, want %d", b[0], formatV1)
			}
			out, err := parseSealed(b)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if out.nonceMode != in.nonceMode || !bytes.Equal(out.nonce, in.nonce) ||
				!bytes.Equal(out.tag, in.tag) || !bytes.Equal(out.body, in.body) {
				t.Fatalf("round trip = %+v, want %+v", out, in)
			}
		}
	})

	// Every AEAD the key service offers seals and opens the seed.
	for _, algorithm := range []string{"aes256-gcm", "chacha20-poly1305", "xchacha20-poly1305"} {
		t.Run(algorithm, func(t *testing.T) {
			ks := newKeyService(t)
			ks.newKey(t, "cluster-kek", algorithm)
			p := ks.plugin(t, "cluster-kek")
			ctx := context.Background()

			enc, err := p.Encrypt(ctx, "uid-1", seed())
			if err != nil {
				t.Fatalf("Encrypt: %v", err)
			}
			if bytes.Contains(enc.Ciphertext, seed()) {
				t.Fatal("the ciphertext carries the seed in the clear")
			}
			got, err := p.Decrypt(ctx, "uid-2", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID})
			if err != nil {
				t.Fatalf("Decrypt: %v", err)
			}
			if !bytes.Equal(got, seed()) {
				t.Fatalf("Decrypt = %x, want %x", got, seed())
			}
		})
	}
}

func TestSealed_TamperRefused(t *testing.T) {
	ks := newKeyService(t)
	ks.newKey(t, "cluster-kek", "aes256-gcm")
	ks.newKey(t, "other-kek", "aes256-gcm")
	p := ks.plugin(t, "cluster-kek", "other-kek")
	ctx := context.Background()

	enc, err := p.Encrypt(ctx, "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	ct := enc.Ciphertext
	// Layout: format, nonce mode, nonce length, nonce, tag length, tag, body.
	nonceLen := int(ct[2])
	tagAt := 3 + nonceLen
	tagLen := int(ct[tagAt])
	bodyAt := tagAt + 1 + tagLen

	flip := func(i int) []byte {
		b := bytes.Clone(ct)
		b[i] ^= 0x01
		return b
	}
	set := func(i int, v byte) []byte {
		b := bytes.Clone(ct)
		b[i] = v
		return b
	}
	cases := map[string][]byte{
		"format byte":        set(0, formatV1+1),
		"format byte zero":   set(0, 0),
		"nonce mode":         set(1, nonceModeRandom),
		"nonce mode unknown": set(1, 0x7f),
		"nonce length":       set(2, byte(nonceLen-1)),
		"nonce first byte":   flip(3),
		"nonce last byte":    flip(tagAt - 1),
		"tag length":         set(tagAt, byte(tagLen-1)),
		"tag first byte":     flip(tagAt + 1),
		"tag last byte":      flip(bodyAt - 1),
		"body first byte":    flip(bodyAt),
		"body last byte":     flip(len(ct) - 1),
		"body truncated":     ct[:len(ct)-1],
		"body removed":       ct[:bodyAt],
		"byte appended":      append(bytes.Clone(ct), 0),
		"header only":        ct[:3],
		"empty":              {},
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: bad, KeyID: enc.KeyID})
			if err == nil {
				t.Fatalf("Decrypt accepted a tampered %s and returned %x", name, got)
			}
		})
	}

	// The key_id is a field of the ciphertext too: the same bytes under
	// another key, or another version of the key, are refused.
	t.Run("key_id other key", func(t *testing.T) {
		if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: ct, KeyID: "other-kek/1"}); err == nil {
			t.Fatal("Decrypt opened bytes sealed under cluster-kek as other-kek")
		}
	})
	t.Run("key_id other version", func(t *testing.T) {
		v := ks.rotate(t, "cluster-kek")
		other := keyID{name: "cluster-kek", version: v}.String()
		if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: ct, KeyID: other}); err == nil {
			t.Fatal("Decrypt opened version 1 bytes as version 2")
		}
	})
	t.Run("annotations", func(t *testing.T) {
		req := &service.DecryptRequest{Ciphertext: ct, KeyID: enc.KeyID, Annotations: map[string][]byte{"x.example.com": {1}}}
		if _, err := p.Decrypt(ctx, "uid", req); !errors.Is(err, ErrAnnotations) {
			t.Fatalf("Decrypt with annotations: %v, want ErrAnnotations", err)
		}
	})

	// The untouched ciphertext still opens: each refusal above was the
	// tampering, not the key.
	if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: ct, KeyID: enc.KeyID}); err != nil {
		t.Fatalf("Decrypt of the untouched ciphertext: %v", err)
	}
}
