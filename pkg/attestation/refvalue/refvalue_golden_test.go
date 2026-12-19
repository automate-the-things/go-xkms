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

package refvalue

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"testing"

	"github.com/veraison/go-cose"
	"github.com/veraison/swid"
)

// updateRefValueGolden regenerates the reference-value golden fixture. The
// signed CoRIM go-xkms reads its reference values from is a wire format (SPEC
// row public-surface-stability). Before the version 1 release-candidate
// freeze it may change: regenerate with -update.
var updateRefValueGolden = flag.Bool("update", false,
	"regenerate the reference-value golden fixture under testdata/wire-format")

const refValueGoldenPath = "testdata/wire-format/reference-values-v1.cbor"

// goldenRefValueKey is the fixed signer key of the fixture: Ed25519 signs
// deterministically, so the signed CoRIM bytes are fixed.
func goldenRefValueKey() ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(0x40 + i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func readRefValueGolden(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(refValueGoldenPath)
	if err != nil {
		t.Fatalf("read golden %s (generate with -update): %v", refValueGoldenPath, err)
	}
	return b
}

// TestRefValueGolden_SignWritesTheGoldenCoRIM pins the signed CoRIM bytes:
// the COSE_Sign1 headers, the corim-meta and the unsigned CoRIM payload.
func TestRefValueGolden_SignWritesTheGoldenCoRIM(t *testing.T) {
	signed, err := Sign(context.Background(), buildUnsigned(t, buildCoMID(t), nil),
		goldenRefValueKey(), cose.AlgorithmEdDSA, testSignerName)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if *updateRefValueGolden {
		if err := os.MkdirAll(filepath.Dir(refValueGoldenPath), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(refValueGoldenPath, signed, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if golden := readRefValueGolden(t); !bytes.Equal(signed, golden) {
		t.Fatalf("the signed CoRIM changed:\n got  %x\n want %x\n"+
			"before the release-candidate freeze regenerate with -update", signed, golden)
	}
}

// TestRefValueGolden_VerifiesTheGoldenCoRIM reads the committed CoRIM with
// the current code and checks every reference value it carries.
func TestRefValueGolden_VerifiesTheGoldenCoRIM(t *testing.T) {
	m, err := VerifySigned(readRefValueGolden(t), VerifyOptions{
		PublicKey: goldenRefValueKey().Public(),
		Now:       fixedNow,
	})
	if err != nil {
		t.Fatalf("VerifySigned golden: %v", err)
	}
	checkManifest(t, m)
	checkGoldenDigests(t, m)
}

// checkGoldenDigests checks the PCR digests the committed CoRIM carries, as
// decoded and as appraisal consumes them: PCR 0 under SHA-256 and SHA-384,
// PCR 7 under SHA-256, each algorithm and value.
func checkGoldenDigests(t *testing.T, m *Manifest) {
	t.Helper()
	ms := m.ReferenceValues[0].Measurements
	m0, m7 := ms[0], ms[1]
	if m0.Key.Kind != KeyKindUint || m0.Key.Uint != 0 || len(m0.Digests) != 2 ||
		m0.Digests[0].Algorithm != swid.Sha256 || !bytes.Equal(m0.Digests[0].Value, pcr0SHA256[:]) ||
		m0.Digests[1].Algorithm != swid.Sha384 || !bytes.Equal(m0.Digests[1].Value, pcr0SHA384[:]) {
		t.Fatalf("pcr0 digests = %+v", m0)
	}
	if m7.Key.Kind != KeyKindUint || m7.Key.Uint != 7 || len(m7.Digests) != 1 ||
		m7.Digests[0].Algorithm != swid.Sha256 || !bytes.Equal(m7.Digests[0].Value, pcr7SHA256[:]) {
		t.Fatalf("pcr7 digests = %+v", m7)
	}

	sha256Values, err := m.PCRDigests(crypto.SHA256)
	if err != nil {
		t.Fatalf("PCRDigests(SHA256): %v", err)
	}
	if len(sha256Values) != 2 || len(sha256Values[0]) != 1 || len(sha256Values[7]) != 1 ||
		!bytes.Equal(sha256Values[0][0], pcr0SHA256[:]) || !bytes.Equal(sha256Values[7][0], pcr7SHA256[:]) {
		t.Fatalf("golden sha256 values = %x", sha256Values)
	}
	sha384Values, err := m.PCRDigests(crypto.SHA384)
	if err != nil {
		t.Fatalf("PCRDigests(SHA384): %v", err)
	}
	if len(sha384Values) != 1 || len(sha384Values[0]) != 1 || !bytes.Equal(sha384Values[0][0], pcr0SHA384[:]) {
		t.Fatalf("golden sha384 values = %x", sha384Values)
	}
}

// TestRefValueGolden_RefusesAnAlteredGoldenCoRIM shows the fixture check is
// live: the golden CoRIM with its last byte (inside the signature) changed
// does not verify.
func TestRefValueGolden_RefusesAnAlteredGoldenCoRIM(t *testing.T) {
	b := readRefValueGolden(t)
	if len(b) == 0 {
		t.Fatal("golden is empty")
	}
	b[len(b)-1] ^= 0xff
	_, err := VerifySigned(b, VerifyOptions{PublicKey: goldenRefValueKey().Public(), Now: fixedNow})
	if !errors.Is(err, ErrSignature) {
		t.Fatalf("altered CoRIM: err = %v, want ErrSignature", err)
	}
}
