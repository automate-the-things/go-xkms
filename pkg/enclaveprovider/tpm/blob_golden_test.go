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

package tpm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/go-tpm/tpm2"
)

// The TPM enclave key-blob golden is the public-surface-stability guard for
// the blob Protect returns (docs/SPEC.md row public-surface-stability): a
// version 1 blob framing the sealed-object public area Protect makes and a
// private area of the size a 32-byte key has under the SHA-256, AES-128
// parent is committed in testdata/blob-golden. New code must read it
// (version, both areas, the public area's template) and must still frame it
// byte for byte, so a changed version byte, size field, area order or
// sealed-object template fails the build. The private area is not one a TPM
// sealed: only the TPM that sealed it could open it, so no device unseal is
// pinned here. Regenerate before the release-candidate freeze with
// -update-tpm-blob-golden.
var updateTPMBlobGolden = flag.Bool("update-tpm-blob-golden", false,
	"rewrite testdata/blob-golden/key-blob-v1.hex from goldenBlobAreas")

const tpmBlobGoldenPath = "testdata/blob-golden/key-blob-v1.hex"

const tpmBlobGoldenHeader = `# Golden TPM enclave key blob (version 1) of docs/SPEC.md row
# public-surface-stability: goldenBlobAreas framed by encodeBlob, as hex, 32
# bytes a line. Guarded by pkg/enclaveprovider/tpm/blob_golden_test.go.
# Regenerate with -update-tpm-blob-golden; from the release-candidate freeze
# new code must still read this blob.
`

// goldenBlobAreas is the fixed public and private area the golden frames:
// the sealed-object template with a fixed 32-byte unique, and a private area
// of sealedPrivateBytes counting bytes.
func goldenBlobAreas() (public, private []byte) {
	unique := sha256.Sum256([]byte("go-xkms TPM enclave key-blob golden"))
	public = tpm2.Marshal(sealedTemplate(unique[:]))
	private = make([]byte, sealedPrivateBytes)
	for i := range private {
		private[i] = byte(i)
	}
	return public, private
}

func readTPMBlobGolden(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(tpmBlobGoldenPath)
	if err != nil {
		t.Fatalf("read TPM key-blob golden: %v", err)
	}
	var hexText strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		hexText.WriteString(line)
	}
	blob, err := hex.DecodeString(hexText.String())
	if err != nil {
		t.Fatalf("TPM key-blob golden is not hex: %v", err)
	}
	return blob
}

func renderTPMBlob(blob []byte) string {
	var b strings.Builder
	b.WriteString(tpmBlobGoldenHeader)
	for off := 0; off < len(blob); off += 32 {
		b.WriteString(hex.EncodeToString(blob[off:min(off+32, len(blob))]))
		b.WriteByte('\n')
	}
	return b.String()
}

func TestEnclaveBlobGolden_TPMReadsAndFramesTheCommittedBlob(t *testing.T) {
	public, private := goldenBlobAreas()
	written := mustEncodeBlob(t, public, private)
	if *updateTPMBlobGolden {
		if err := os.MkdirAll(filepath.Dir(tpmBlobGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(tpmBlobGoldenPath, []byte(renderTPMBlob(written)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden := readTPMBlobGolden(t)

	if golden[0] != tpmBlobVersion {
		t.Fatalf("golden version byte %d, want %d", golden[0], tpmBlobVersion)
	}
	gotPub, gotPriv, err := parseBlob(golden)
	if err != nil {
		t.Fatalf("parseBlob of the committed golden: %v; new code must still read a version 1 blob", err)
	}
	if len(gotPub) != sealedPublicBytes || !bytes.Equal(gotPub, public) {
		t.Fatalf("golden public area (%d bytes) is not the sealed-object template Protect makes", len(gotPub))
	}
	if !bytes.Equal(gotPriv, private) {
		t.Fatal("golden private area was not recovered")
	}
	if !bytes.Equal(written, golden) {
		t.Fatalf("encodeBlob no longer frames the golden byte for byte:\n got  %x\n want %x\n"+
			"before the release-candidate freeze regenerate with -update-tpm-blob-golden", written, golden)
	}
}

// TestEnclaveBlobGolden_TPMRefusesAnAlteredGolden holds the reader to the
// golden's framing: another version, a size field that no longer covers its
// area, trailing bytes and a changed template are each refused.
func TestEnclaveBlobGolden_TPMRefusesAnAlteredGolden(t *testing.T) {
	golden := readTPMBlobGolden(t)
	alter := map[string]func([]byte) []byte{
		"version 2":       func(b []byte) []byte { b[0] = 2; return b },
		"public size":     func(b []byte) []byte { b[2]++; return b },
		"trailing byte":   func(b []byte) []byte { return append(b, 0) },
		"template change": func(b []byte) []byte { b[1+2+5] ^= 0x01; return b },
	}
	for name, f := range alter {
		_, _, err := parseBlob(f(bytes.Clone(golden)))
		if err == nil {
			t.Errorf("%s: parseBlob accepted the altered golden", name)
			continue
		}
		requireAuth(t, err)
	}
}
