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
	"crypto/aes"
	"crypto/cipher"
	"crypto/fips140"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"k8s.io/kms/pkg/service"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// updateCiphertextGolden regenerates the ciphertext golden fixture of the
// mode the test process runs in: the explicit-nonce one by default, the
// random-nonce one under GODEBUG=fips140=only. The API server stores these
// bytes in etcd (SPEC row public-surface-stability): a seed sealed before an
// upgrade must open after it. Before the version 1 release-candidate freeze
// the format may change; from the freeze an incompatible change needs a new
// format number.
var updateCiphertextGolden = flag.Bool("update", false,
	"regenerate the KMS ciphertext golden fixture under testdata/stored-format")

const (
	// goldenKeyName and goldenKeyID name the fixtures' key: format 1 binds
	// the name, and the key_id is what the API server stores beside the
	// ciphertext.
	goldenKeyName = "golden-kek"
	goldenKeyID   = "golden-kek/1"

	// goldenLabel is the additional-data label of format 1, written out so
	// that a change to additionalDataLabel fails here.
	goldenLabel = "go-xkms kubernetes-kms-plugin\x00"

	goldenWrapAlgorithm = "RSA_AES_KEY_WRAP_SHA_256"
)

// ciphertextGolden is one committed ciphertext: what Service.Encrypt
// returned for seed() under goldenKey.
type ciphertextGolden struct {
	name      string
	path      string
	nonceMode byte
}

var (
	explicitNonceGolden = ciphertextGolden{"explicit nonce", "testdata/stored-format/kms-ciphertext-v1.hex", 0}
	randomNonceGolden   = ciphertextGolden{"random nonce", "testdata/stored-format/kms-ciphertext-v1-fips.hex", 1}
	ciphertextGoldens   = []ciphertextGolden{explicitNonceGolden, randomNonceGolden}
)

// goldenKey is the fixtures' AES-256 key, a constant byte pattern that
// protects nothing.
func goldenKey() []byte { return bytes.Repeat([]byte{0x42}, 32) }

// read returns the committed ciphertext.
func (g ciphertextGolden) read(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(g.path)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", g.path, err)
	}
	ct, err := hex.DecodeString(string(bytes.TrimSpace(b)))
	if err != nil {
		t.Fatalf("decode golden %s: %v", g.path, err)
	}
	return ct
}

// importKey imports material as an AES-256-GCM key, by the key service's own
// import protocol.
func (k *keyService) importKey(t *testing.T, name string, material []byte) {
	t.Helper()
	ctx := context.Background()
	params, err := k.client.GetImportParameters(ctx, &transport.GetImportParametersRequest{
		KeyID: name, KeyType: "aes", KeySize: 256, Algorithm: goldenWrapAlgorithm,
	})
	if err != nil {
		t.Fatalf("import parameters for %s: %v", name, err)
	}
	wrapped, err := k.client.WrapKey(ctx, &transport.WrapKeyRequest{
		KeyMaterial: material, Algorithm: params.Algorithm, WrappingPublicKey: params.WrappingPublicKey,
		ImportToken: params.ImportToken, KeySpec: params.KeySpec,
	})
	if err != nil {
		t.Fatalf("wrap %s: %v", name, err)
	}
	if _, err := k.client.ImportKey(ctx, &transport.ImportKeyRequest{
		KeyID: name, KeyType: "aes", KeySize: 256, Algorithm: goldenWrapAlgorithm,
		WrappedKeyMaterial: wrapped.WrappedKeyMaterial, ImportToken: params.ImportToken, Metadata: wrapped.Metadata,
	}); err != nil {
		t.Fatalf("import %s: %v", name, err)
	}
}

// TestCiphertextGolden_EncryptWritesTheGoldenShape seals the golden seed
// with the current code and holds the result to the committed ciphertext of
// the same mode: the key_id, the length and every byte that is not nonce,
// tag or sealed seed. The nonce is random, so the rest differs per seal.
func TestCiphertextGolden_EncryptWritesTheGoldenShape(t *testing.T) {
	golden := explicitNonceGolden
	if fips140.Enforced() {
		golden = randomNonceGolden
	}
	ks := newKeyService(t)
	ks.importKey(t, goldenKeyName, goldenKey())
	enc, err := ks.plugin(t, goldenKeyName).Encrypt(context.Background(), "uid", seed())
	if err != nil {
		t.Fatalf("Encrypt: %v", err)
	}
	if enc.KeyID != goldenKeyID {
		t.Errorf("key_id = %q, want %q", enc.KeyID, goldenKeyID)
	}
	if *updateCiphertextGolden {
		if err := os.MkdirAll(filepath.Dir(golden.path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden.path, []byte(hex.EncodeToString(enc.Ciphertext)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := golden.read(t)
	if len(enc.Ciphertext) != len(want) {
		t.Fatalf("Encrypt wrote %d bytes, the golden holds %d", len(enc.Ciphertext), len(want))
	}
	if got := enc.Ciphertext[:headerBytes]; !bytes.Equal(got, want[:headerBytes]) {
		t.Errorf("header = %x, want %x", got, want[:headerBytes])
	}
	tagLenAt := headerBytes + int(want[2])
	if enc.Ciphertext[tagLenAt] != want[tagLenAt] {
		t.Errorf("tag length byte = %d, want %d", enc.Ciphertext[tagLenAt], want[tagLenAt])
	}
}

// TestCiphertextGolden_FramingAndAdditionalData reads each committed
// ciphertext with parseSealed, holds the fields to the layout of format 1
// written out by offset, writes the framing again byte for byte, and opens
// the fields with the standard library's AES-GCM under additional data
// written out here. Neither the framing nor the additional data can change
// in the writer and the reader together without failing it.
func TestCiphertextGolden_FramingAndAdditionalData(t *testing.T) {
	for _, g := range ciphertextGoldens {
		t.Run(g.name, func(t *testing.T) {
			ct := g.read(t)
			// format | nonce mode | nonce length | nonce (12) | tag length | tag (16) | body (32)
			if len(ct) != 3+12+1+16+32 || !bytes.Equal(ct[:3], []byte{1, g.nonceMode, 12}) || ct[15] != 16 {
				t.Fatalf("golden is not a format 1 ciphertext of the seed: %x", ct)
			}
			nonce, tag, body := ct[3:15], ct[16:32], ct[32:]

			s, err := parseSealed(ct)
			if err != nil {
				t.Fatalf("parseSealed: %v", err)
			}
			if s.nonceMode != g.nonceMode || !bytes.Equal(s.nonce, nonce) || !bytes.Equal(s.tag, tag) || !bytes.Equal(s.body, body) {
				t.Errorf("parseSealed = %+v, want nonce %x tag %x body %x", s, nonce, tag, body)
			}
			again, err := s.marshal()
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			if !bytes.Equal(again, ct) {
				t.Errorf("the framing changed:\n got  %x\n want %x", again, ct)
			}

			ad := append([]byte(goldenLabel), 1, g.nonceMode)
			ad = append(ad, goldenKeyName...)
			if got := additionalData(goldenKeyName, g.nonceMode); !bytes.Equal(got, ad) {
				t.Errorf("additional data = %q, want %q", got, ad)
			}
			block, err := aes.NewCipher(goldenKey())
			if err != nil {
				t.Fatal(err)
			}
			// This AEAD takes nonce, sealed bytes and tag as one input and
			// is allowed in every FIPS mode.
			aead, err := cipher.NewGCMWithRandomNonce(block)
			if err != nil {
				t.Fatal(err)
			}
			plain, err := aead.Open(nil, nil, bytes.Join([][]byte{nonce, body, tag}, nil), ad)
			if err != nil {
				t.Fatalf("open the golden with the standard library: %v", err)
			}
			if !bytes.Equal(plain, seed()) {
				t.Errorf("plaintext = %x, want %x", plain, seed())
			}
		})
	}
}

// TestCiphertextGolden_DecryptOpensTheCommittedCiphertext opens the exact
// committed bytes through Service.Decrypt and the real key service. A
// changed format byte, a changed nonce mode, another key name over the same
// key material and another key are each refused.
//
// Under GODEBUG=fips140=only the key service refuses to open with an
// explicit nonce, so there that fixture must be refused.
func TestCiphertextGolden_DecryptOpensTheCommittedCiphertext(t *testing.T) {
	const sameKeyOtherName = "golden-kek-2"
	ctx := context.Background()
	ks := newKeyService(t)
	ks.importKey(t, goldenKeyName, goldenKey())
	ks.importKey(t, sameKeyOtherName, goldenKey())
	p := ks.plugin(t, goldenKeyName, sameKeyOtherName)

	set := func(ct []byte, i int, v byte) []byte {
		b := bytes.Clone(ct)
		b[i] = v
		return b
	}
	for _, g := range ciphertextGoldens {
		t.Run(g.name, func(t *testing.T) {
			ct := g.read(t)
			got, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: ct, KeyID: goldenKeyID})
			if fips140.Enforced() && g.nonceMode == nonceModeDefault {
				if err == nil {
					t.Fatal("fips140=only opened an explicit-nonce ciphertext")
				}
				return
			}
			if err != nil {
				t.Fatalf("Decrypt no longer opens a committed ciphertext: %v", err)
			}
			if !bytes.Equal(got, seed()) {
				t.Fatalf("Decrypt = %x, want %x", got, seed())
			}

			if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: set(ct, 0, 2), KeyID: goldenKeyID}); !errors.Is(err, ErrMalformedCiphertext) {
				t.Errorf("format byte 2: err = %v, want ErrMalformedCiphertext", err)
			}
			if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: set(ct, 1, g.nonceMode^1), KeyID: goldenKeyID}); err == nil {
				t.Error("Decrypt opened the golden under the other nonce mode")
			}
			if _, err := p.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: ct, KeyID: sameKeyOtherName + "/1"}); err == nil {
				t.Error("Decrypt opened the golden under another key name")
			}
		})
	}

	// The refusals under the other name are the name's: that key opens what
	// it sealed itself.
	t.Run("the other key works", func(t *testing.T) {
		other := ks.plugin(t, sameKeyOtherName)
		enc, err := other.Encrypt(ctx, "uid", seed())
		if err != nil {
			t.Fatalf("Encrypt: %v", err)
		}
		if _, err := other.Decrypt(ctx, "uid", &service.DecryptRequest{Ciphertext: enc.Ciphertext, KeyID: enc.KeyID}); err != nil {
			t.Fatalf("Decrypt: %v", err)
		}
	})
}

// TestCiphertextGolden_NeedsItsKey shows the committed bytes are real
// ciphertext: a key of the same name with other material does not open them.
func TestCiphertextGolden_NeedsItsKey(t *testing.T) {
	ks := newKeyService(t)
	ks.importKey(t, goldenKeyName, bytes.Repeat([]byte{0x43}, 32))
	p := ks.plugin(t, goldenKeyName)
	for _, g := range ciphertextGoldens {
		t.Run(g.name, func(t *testing.T) {
			if _, err := p.Decrypt(context.Background(), "uid", &service.DecryptRequest{Ciphertext: g.read(t), KeyID: goldenKeyID}); err == nil {
				t.Fatal("Decrypt opened the golden under other key material")
			}
		})
	}
}
