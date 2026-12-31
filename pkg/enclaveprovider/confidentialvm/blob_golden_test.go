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

package confidentialvm

import (
	"bytes"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-enclave"
)

// The confidential-VM enclave key-blob golden is the public-surface-stability
// guard for the blob Protect returns (docs/SPEC.md row
// public-surface-stability): a version 1 blob that sealBlob wrote for
// testRequest under a fixed derived key is committed in testdata/blob-golden.
// New code must read it (version, the key request it binds, the AES-GCM
// opening under the derived key) and must still write its header byte for
// byte, so a changed version byte, key request layout, additional data or
// nonce placement fails the build. The nonce is random, so the whole blob
// is not rewritten byte for byte. Regenerate before the release-candidate
// freeze with -update-cvm-blob-golden.
var updateCVMBlobGolden = flag.Bool("update-cvm-blob-golden", false,
	"rewrite testdata/blob-golden/key-blob-v1.hex with sealBlob")

const cvmBlobGoldenPath = "testdata/blob-golden/key-blob-v1.hex"

const cvmBlobGoldenHeader = `# Golden confidential-VM enclave key blob (version 1) of docs/SPEC.md row
# public-surface-stability: goldenBlobKey sealed by sealBlob for testRequest
# under goldenDerivedKey, as hex, 32 bytes a line. Guarded by
# pkg/enclaveprovider/confidentialvm/blob_golden_test.go. Regenerate with
# -update-cvm-blob-golden; from the release-candidate freeze new code must
# still read this blob.
`

// goldenDerivedKey and goldenBlobKey are the fixed derived key the golden is
// sealed under and the key it carries.
func goldenDerivedKey() []byte { return bytes.Repeat([]byte{0x11}, derivedKeySize) }

func goldenBlobKey() []byte {
	k := make([]byte, 32)
	for i := range k {
		k[i] = byte(0xc0 + i)
	}
	return k
}

func readCVMBlobGolden(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(cvmBlobGoldenPath)
	if err != nil {
		t.Fatalf("read confidential-VM key-blob golden: %v", err)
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
		t.Fatalf("confidential-VM key-blob golden is not hex: %v", err)
	}
	return blob
}

func TestEnclaveBlobGolden_ConfidentialVMReadsTheCommittedBlob(t *testing.T) {
	dk, key := goldenDerivedKey(), goldenBlobKey()
	written, err := sealBlob(dk, testRequest, key)
	if err != nil {
		t.Fatalf("sealBlob: %v", err)
	}
	if *updateCVMBlobGolden {
		var b strings.Builder
		b.WriteString(cvmBlobGoldenHeader)
		for off := 0; off < len(written); off += 32 {
			b.WriteString(hex.EncodeToString(written[off:min(off+32, len(written))]))
			b.WriteByte('\n')
		}
		if err := os.MkdirAll(filepath.Dir(cvmBlobGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cvmBlobGoldenPath, []byte(b.String()), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	golden := readCVMBlobGolden(t)

	kp := &KeyProtector{req: testRequest}
	req, err := kp.blobRequest(golden, len(key))
	if err != nil {
		t.Fatalf("blobRequest of the committed golden: %v; new code must still read a version 1 blob", err)
	}
	if req != testRequest {
		t.Fatalf("golden binds %+v, want %+v", req, testRequest)
	}
	got := make([]byte, len(key))
	if err := openBlob(dk, golden, got); err != nil {
		t.Fatalf("openBlob of the committed golden: %v", err)
	}
	if !bytes.Equal(got, key) {
		t.Fatal("the committed golden did not open to its key")
	}
	if len(written) != len(golden) || !bytes.Equal(written[:blobAADSize], golden[:blobAADSize]) {
		t.Fatalf("sealBlob no longer writes the golden's header:\n got  %x\n want %x\n"+
			"before the release-candidate freeze regenerate with -update-cvm-blob-golden",
			written[:min(blobAADSize, len(written))], golden[:blobAADSize])
	}
}

// TestEnclaveBlobGolden_ConfidentialVMRefusesAnAlteredGolden holds the
// reader to the golden: another version, a request for a higher TCB and a
// flipped ciphertext byte are each refused as sealed-authentication
// failures.
func TestEnclaveBlobGolden_ConfidentialVMRefusesAnAlteredGolden(t *testing.T) {
	golden := readCVMBlobGolden(t)
	kp := &KeyProtector{req: testRequest}
	key := goldenBlobKey()

	for name, i := range map[string]int{"version 2": 0, "guest svn": 21} {
		b := bytes.Clone(golden)
		b[i] = map[string]byte{"version 2": 2, "guest svn": 4}[name]
		if _, err := kp.blobRequest(b, len(key)); !errors.Is(err, enclave.ErrSealedAuthentication) {
			t.Errorf("%s: blobRequest = %v, want ErrSealedAuthentication", name, err)
		}
	}
	b := bytes.Clone(golden)
	b[len(b)-1] ^= 0x01
	if err := openBlob(goldenDerivedKey(), b, make([]byte, len(key))); !errors.Is(err, enclave.ErrSealedAuthentication) {
		t.Errorf("flipped tag byte: openBlob = %v, want ErrSealedAuthentication", err)
	}
}
