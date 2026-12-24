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

package keyrelease

import (
	"bytes"
	"crypto"
	"errors"
	"testing"

	// Registers the register-bank hashes the quote carrier uses.
	_ "crypto/sha256"
	_ "crypto/sha512"
)

// The register banks a TPM quote may select (pkg/attestation/evidence
// accepts SHA-256, SHA-384 and SHA-512).
var quoteBanks = []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512}

func vtpmBindingInputs() (Params, []byte, []byte) {
	p := Params{BindingHash: "SHA-512", Suites: []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM, "X-WING/HKDF-SHA-256/AES-256-GCM"}}
	return p, bytes.Repeat([]byte{0x5a}, NonceSize), []byte("vtpm attestation key spki")
}

// TestVTPMBindingDigest_OneFormTwoCarriers proves there is one vTPM binding
// digest: the report-data carrier holds its 64 bytes, the quote carrier
// holds the hash of the same 64 bytes with the quoted bank's hash, and a
// changed nonce, key, hash name or suite offer changes both carriers.
func TestVTPMBindingDigest_OneFormTwoCarriers(t *testing.T) {
	p, nonce, spki := vtpmBindingInputs()
	report, err := VTPMBindingDigest(p, nonce, spki)
	if err != nil {
		t.Fatalf("VTPMBindingDigest: %v", err)
	}
	if len(report) != ReportDataSize {
		t.Fatalf("report-data carrier is %d bytes, want %d", len(report), ReportDataSize)
	}
	short, err := VTPMBindingDigest(Params{BindingHash: "SHA-384", Suites: p.Suites}, nonce, spki)
	if err != nil {
		t.Fatalf("VTPMBindingDigest SHA-384: %v", err)
	}
	if len(short) != ReportDataSize || !bytes.Equal(short[48:], make([]byte, ReportDataSize-48)) {
		t.Fatalf("a SHA-384 digest is not zero-padded to %d bytes: %x", ReportDataSize, short)
	}
	release, err := BindingDigest(p, nonce, spki)
	if err != nil {
		t.Fatalf("BindingDigest: %v", err)
	}
	if bytes.Equal(release, report) {
		t.Fatal("the vTPM binding digest equals the release binding digest")
	}

	quotes := map[crypto.Hash][]byte{}
	for _, bank := range quoteBanks {
		q, err := VTPMQuoteQualifyingData(report, bank)
		if err != nil {
			t.Fatalf("VTPMQuoteQualifyingData %v: %v", bank, err)
		}
		h := bank.New()
		h.Write(report)
		if want := h.Sum(nil); !bytes.Equal(q, want) {
			t.Fatalf("quote carrier for %v = %x, want the %v hash of the 64 bytes %x", bank, q, bank, want)
		}
		quotes[bank] = q
	}
	if _, err := VTPMQuoteQualifyingData(report[:32], crypto.SHA256); err == nil {
		t.Fatal("the quote carrier took a digest that is not the padded 64 bytes")
	}

	other := bytes.Repeat([]byte{0xa5}, NonceSize)
	changed := map[string]struct {
		p     Params
		nonce []byte
		spki  []byte
	}{
		"nonce":       {p, other, spki},
		"key":         {p, nonce, []byte("another vtpm attestation key spki")},
		"hash name":   {Params{BindingHash: "SHA-384", Suites: p.Suites}, nonce, spki},
		"suite offer": {Params{BindingHash: p.BindingHash, Suites: []Suite{p.Suites[1], p.Suites[0]}}, nonce, spki},
	}
	for name, c := range changed {
		d, err := VTPMBindingDigest(c.p, c.nonce, c.spki)
		if err != nil {
			t.Fatalf("%s: VTPMBindingDigest: %v", name, err)
		}
		if bytes.Equal(d, report) {
			t.Errorf("%s: a changed %s leaves the report-data carrier unchanged", name, name)
		}
		for _, bank := range quoteBanks {
			q, err := VTPMQuoteQualifyingData(d, bank)
			if err != nil {
				t.Fatalf("%s: VTPMQuoteQualifyingData %v: %v", name, bank, err)
			}
			if bytes.Equal(q, quotes[bank]) {
				t.Errorf("%s: a changed %s leaves the %v quote carrier unchanged", name, name, bank)
			}
		}
	}
}

// TestVTPMBindingDigest_FitsEveryBank proves the quote carrier is never
// longer than the digest of the bank it is quoted with, for every binding
// hash, so a TPM accepts it as qualifying data; a bank a quote may not
// select is refused.
func TestVTPMBindingDigest_FitsEveryBank(t *testing.T) {
	p, nonce, spki := vtpmBindingInputs()
	for _, name := range []string{"SHA-384", "SHA-512"} {
		d, err := VTPMBindingDigest(Params{BindingHash: name, Suites: p.Suites}, nonce, spki)
		if err != nil {
			t.Fatalf("VTPMBindingDigest %s: %v", name, err)
		}
		for _, bank := range quoteBanks {
			q, err := VTPMQuoteQualifyingData(d, bank)
			if err != nil {
				t.Fatalf("%s over %v: %v", name, bank, err)
			}
			if len(q) == 0 || len(q) > bank.Size() {
				t.Errorf("%s over %v: qualifying data is %d bytes, the bank's digest %d", name, bank, len(q), bank.Size())
			}
		}
	}
	d, err := VTPMBindingDigest(p, nonce, spki)
	if err != nil {
		t.Fatalf("VTPMBindingDigest: %v", err)
	}
	for _, bank := range []crypto.Hash{crypto.SHA1, crypto.MD5, 0} {
		if _, err := VTPMQuoteQualifyingData(d, bank); !errors.Is(err, ErrNoAllowedAlgorithm) {
			t.Errorf("bank %v: err = %v, want ErrNoAllowedAlgorithm", bank, err)
		}
	}
}
