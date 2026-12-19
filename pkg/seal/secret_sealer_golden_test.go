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

package seal

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// updateSealedBlobGolden regenerates the sealed-blob golden fixture. The
// sealed blob (types.SealedData, JSON) is a stored format (SPEC row
// public-surface-stability): data sealed before an upgrade must unseal after
// it. Before the version 1 release-candidate freeze it may change:
// regenerate with -update.
var updateSealedBlobGolden = flag.Bool("update", false,
	"regenerate the sealed-blob golden fixture under testdata/stored-format")

const sealedBlobGoldenPath = "testdata/stored-format/sealed-blob-secret-sealer-v1.json"

var (
	sealedBlobGoldenSecret    = bytes.Repeat([]byte{0x42}, 32)
	sealedBlobGoldenPlaintext = []byte("go-xkms sealed-blob golden plaintext")
	sealedBlobGoldenAAD       = []byte("go-xkms sealed-blob golden aad")
)

// TestSealedBlobGolden_UnsealsTheGoldenBlob decodes the committed sealed blob
// with the current code, checks its fields, and unseals it under the fixed
// secret. The AES-GCM nonce is random, so the fixture is written only with
// -update and never compared byte for byte.
func TestSealedBlobGolden_UnsealsTheGoldenBlob(t *testing.T) {
	sealer, err := NewSecretSealer(sealedBlobGoldenSecret)
	if err != nil {
		t.Fatalf("NewSecretSealer: %v", err)
	}
	ctx := context.Background()

	if *updateSealedBlobGolden {
		sealed, err := sealer.Seal(ctx, sealedBlobGoldenPlaintext, &types.SealOptions{AAD: sealedBlobGoldenAAD})
		if err != nil {
			t.Fatalf("Seal: %v", err)
		}
		b, err := json.Marshal(sealed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(sealedBlobGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(sealedBlobGoldenPath, append(b, '\n'), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	golden, err := os.ReadFile(sealedBlobGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", sealedBlobGoldenPath, err)
	}

	var fields map[string]json.RawMessage
	if err := json.Unmarshal(golden, &fields); err != nil {
		t.Fatalf("decode sealed blob: %v", err)
	}
	for _, name := range []string{"backend", "ciphertext", "nonce"} {
		if _, ok := fields[name]; !ok {
			t.Errorf("sealed blob has no %q field", name)
		}
	}

	var sealed types.SealedData
	if err := json.Unmarshal(golden, &sealed); err != nil {
		t.Fatalf("decode sealed blob: %v", err)
	}
	if sealed.Backend != types.BackendTypeSoftware {
		t.Errorf("backend = %q, want %q", sealed.Backend, types.BackendTypeSoftware)
	}
	if len(sealed.Nonce) != 12 {
		t.Errorf("nonce is %d bytes, want 12", len(sealed.Nonce))
	}
	if want := len(sealedBlobGoldenPlaintext) + 16; len(sealed.Ciphertext) != want {
		t.Errorf("ciphertext is %d bytes, want %d (plaintext and 16-byte tag)", len(sealed.Ciphertext), want)
	}

	plaintext, err := sealer.Unseal(ctx, &sealed, &types.UnsealOptions{AAD: sealedBlobGoldenAAD})
	if err != nil {
		t.Fatalf("Unseal of the golden sealed blob: %v", err)
	}
	if !bytes.Equal(plaintext, sealedBlobGoldenPlaintext) {
		t.Fatalf("unsealed = %q, want %q", plaintext, sealedBlobGoldenPlaintext)
	}
}
