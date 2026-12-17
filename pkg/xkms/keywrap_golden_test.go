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

package xkms

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// updateKeyBlobGolden regenerates the key-blob golden fixture. The key blob
// is a stored format (SPEC row public-surface-stability): a key wrapped
// before an upgrade must unwrap after it. Before the version 1
// release-candidate freeze the format may change: regenerate with -update.
// From the freeze an incompatible change needs a new format number.
var updateKeyBlobGolden = flag.Bool("update", false,
	"regenerate the key-blob golden fixture under testdata/stored-format")

// keyBlobGoldenPath is the key blob KeyWrapProvider.Wrap writes, format 1.
const keyBlobGoldenPath = "testdata/stored-format/key-blob-v1.json"

const (
	keyBlobGoldenKeyRef     = "tenant-a/wrap-key"
	keyBlobGoldenNonceMode  = "random"
	keyBlobGoldenKeyVersion = uint32(3)
)

var (
	keyBlobGoldenDEK        = bytes.Repeat([]byte{0x5a}, 32)
	keyBlobGoldenCiphertext = bytes.Repeat([]byte{0xc1}, 32)
	keyBlobGoldenNonce      = bytes.Repeat([]byte{0x0e}, 12)
	keyBlobGoldenTag        = bytes.Repeat([]byte{0x7a}, 16)
)

// goldenKeyWrapCipher stands in for the key service: Encrypt returns fixed
// bytes, so the blob is reproducible, and Decrypt refuses any request whose
// fields differ from the ones Encrypt returned.
type goldenKeyWrapCipher struct{}

func (goldenKeyWrapCipher) Encrypt(_ context.Context, req *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	if req.KeyID != keyBlobGoldenKeyRef || !bytes.Equal(req.AdditionalData, keyWrapAAD(keyBlobGoldenKeyRef)) {
		return nil, errors.New("golden cipher: unexpected encrypt request")
	}
	return &transport.EncryptResponse{
		Ciphertext:   keyBlobGoldenCiphertext,
		Nonce:        keyBlobGoldenNonce,
		Tag:          keyBlobGoldenTag,
		GCMNonceMode: keyBlobGoldenNonceMode,
		KeyVersion:   keyBlobGoldenKeyVersion,
	}, nil
}

func (goldenKeyWrapCipher) Decrypt(_ context.Context, req *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	switch {
	case req.KeyID != keyBlobGoldenKeyRef,
		!bytes.Equal(req.AdditionalData, []byte("go-xkms/keywrap/v1:"+keyBlobGoldenKeyRef)),
		!bytes.Equal(req.Ciphertext, keyBlobGoldenCiphertext),
		!bytes.Equal(req.Nonce, keyBlobGoldenNonce),
		!bytes.Equal(req.Tag, keyBlobGoldenTag),
		req.GCMNonceMode != keyBlobGoldenNonceMode,
		req.KeyVersion != keyBlobGoldenKeyVersion:
		return nil, errors.New("golden cipher: decrypt request does not match the golden blob")
	}
	return &transport.DecryptResponse{Plaintext: keyBlobGoldenDEK, KeyVersion: req.KeyVersion}, nil
}

func goldenKeyWrapProvider() *KeyWrapProvider {
	p := NewKeyWrapProvider("software")
	p.Bind(goldenKeyWrapCipher{})
	return p
}

// TestKeyBlobGolden_WrapWritesTheGoldenBlob pins the bytes Wrap writes.
func TestKeyBlobGolden_WrapWritesTheGoldenBlob(t *testing.T) {
	blob, err := goldenKeyWrapProvider().Wrap(context.Background(), keyBlobGoldenKeyRef, keyBlobGoldenDEK)
	if err != nil {
		t.Fatalf("Wrap: %v", err)
	}
	if *updateKeyBlobGolden {
		if err := os.MkdirAll(filepath.Dir(keyBlobGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(keyBlobGoldenPath, append(blob, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden := readStoredFormatGolden(t, keyBlobGoldenPath)
	if !bytes.Equal(blob, golden) {
		t.Fatalf("the key blob Wrap writes changed:\n got  %s\n want %s\n"+
			"before the release-candidate freeze regenerate with -update", blob, golden)
	}
}

// TestKeyBlobGolden_DecodesTheGoldenBlob decodes the committed blob with the
// current code: each envelope field, then a full Unwrap.
func TestKeyBlobGolden_DecodesTheGoldenBlob(t *testing.T) {
	golden := readStoredFormatGolden(t, keyBlobGoldenPath)

	var env keyWrapEnvelope
	if err := json.Unmarshal(golden, &env); err != nil {
		t.Fatalf("decode key blob: %v", err)
	}
	if env.Format != 1 {
		t.Errorf("format = %d, want 1", env.Format)
	}
	if env.KeyVersion != keyBlobGoldenKeyVersion {
		t.Errorf("key version = %d, want %d", env.KeyVersion, keyBlobGoldenKeyVersion)
	}
	if !bytes.Equal(env.Nonce, keyBlobGoldenNonce) {
		t.Errorf("nonce = %x, want %x", env.Nonce, keyBlobGoldenNonce)
	}
	if !bytes.Equal(env.Tag, keyBlobGoldenTag) {
		t.Errorf("tag = %x, want %x", env.Tag, keyBlobGoldenTag)
	}
	if env.GCMNonceMode != keyBlobGoldenNonceMode {
		t.Errorf("gcm nonce mode = %q, want %q", env.GCMNonceMode, keyBlobGoldenNonceMode)
	}
	if !bytes.Equal(env.Ciphertext, keyBlobGoldenCiphertext) {
		t.Errorf("ciphertext = %x, want %x", env.Ciphertext, keyBlobGoldenCiphertext)
	}

	dek, err := goldenKeyWrapProvider().Unwrap(context.Background(), keyBlobGoldenKeyRef, golden)
	if err != nil {
		t.Fatalf("Unwrap of the golden key blob: %v", err)
	}
	if !bytes.Equal(dek, keyBlobGoldenDEK) {
		t.Fatalf("unwrapped DEK = %x, want %x", dek, keyBlobGoldenDEK)
	}
}

func readStoredFormatGolden(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", path, err)
	}
	return bytes.TrimSuffix(b, []byte("\n"))
}
