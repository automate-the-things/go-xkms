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

package sessionbinding

import (
	"bytes"
	"crypto"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

// testSPKI is the SubjectPublicKeyInfo of RFC 8410's example Ed25519 key.
const testSPKI = "302a300506032b657003210019bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1"

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode %q: %v", s, err)
	}
	return b
}

// sequence returns n bytes counting up from first.
func sequence(first byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = first + byte(i)
	}
	return out
}

func mustLeaf(t *testing.T, p Params, nonce, spki, exporter []byte) []byte {
	t.Helper()
	d, err := LeafDigest(p, nonce, spki, exporter)
	if err != nil {
		t.Fatalf("LeafDigest %+v: %v", p, err)
	}
	return d
}

// The vectors were computed apart from this package, from the definition in
// LeafDigest's comment, with Python's hashlib.
func TestLeafDigest_Vectors(t *testing.T) {
	nonce, exporter := sequence(0, 32), sequence(0x40, ExporterLength)
	for _, tc := range []struct {
		name     string
		hash     string
		exporter []byte
		want     string
	}{
		{"SHA-384 without exporter", "SHA-384", nil, "9cbe700ee8ff18be512124a8739acd76755190d00251bb45c292177054e0c8a10ccb3eff030d4af1059b3c75ff04383a"},
		{"SHA-384 with exporter", "SHA-384", exporter, "9ccddf702a37385338f34f1bdf56f0819b04da0ec9d38ce460907585dd2496b4d87632f3a9b13c00039909c6a59a6a8a"},
		{"SHA-512 without exporter", "SHA-512", nil, "bdef03463f44cecb33ccbd0da9226307c71ba4970da8b806947c493515f36d09ff4103fbe80efca6b2d225e0e1c3f973f8a233bf1398a5f854b37aacb276ce60"},
		{"SHA-512 with exporter", "SHA-512", exporter, "fff22432ea3a6264aa4818df46f05505da9a2a6197d4c7565c29874550c96a35cc1b84e3e53a159e1123b131b967d584d0962207e417cfe049a93d8e9b086f9e"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := mustLeaf(t, Params{BindingHash: tc.hash, TreeHash: DefaultTreeHash}, nonce, unhex(t, testSPKI), tc.exporter)
			if want := unhex(t, tc.want); !bytes.Equal(got, want) {
				t.Errorf("LeafDigest = %x, want %x", got, want)
			}
		})
	}
}

func TestLeafDigest_ChangesWithEachInput(t *testing.T) {
	p := Params{BindingHash: "SHA-512", TreeHash: "SHA-512"}
	nonce, spki, exporter := sequence(0, 32), unhex(t, testSPKI), sequence(0x40, ExporterLength)
	otherSPKI := bytes.Clone(spki)
	otherSPKI[len(otherSPKI)-1] ^= 1

	seen := map[string]string{}
	for _, tc := range []struct {
		name                  string
		p                     Params
		nonce, spki, exporter []byte
	}{
		{"base", p, nonce, spki, exporter},
		{"another nonce", p, sequence(1, 32), spki, exporter},
		{"another serving key", p, nonce, otherSPKI, exporter},
		{"another exporter", p, nonce, spki, sequence(0x41, ExporterLength)},
		{"another binding hash", Params{BindingHash: "SHA-384", TreeHash: "SHA-512"}, nonce, spki, exporter},
		{"another tree hash", Params{BindingHash: "SHA-512", TreeHash: "SHA-384"}, nonce, spki, exporter},
		{"absent exporter", p, nonce, spki, nil},
		{"empty exporter", p, nonce, spki, []byte{}},
		{"byte moved from the serving key to the nonce", p, append(bytes.Clone(nonce), spki[0]), spki[1:], exporter},
	} {
		d := string(mustLeaf(t, tc.p, tc.nonce, tc.spki, tc.exporter))
		if other, dup := seen[d]; dup {
			t.Errorf("%s and %s give one digest", tc.name, other)
		}
		seen[d] = tc.name
	}
}

func TestLeafDigest_RefusesAMissingOrOverLongInput(t *testing.T) {
	p := Params{BindingHash: "SHA-512", TreeHash: DefaultTreeHash}
	nonce, spki, long := sequence(0, 32), unhex(t, testSPKI), make([]byte, math.MaxUint16+1)
	for name, in := range map[string][2][]byte{
		"no nonce":              {nil, spki},
		"over-long nonce":       {long, spki},
		"no serving key":        {nonce, nil},
		"over-long serving key": {nonce, long},
	} {
		if d, err := LeafDigest(p, in[0], in[1], nil); !errors.Is(err, errInvalidInput) || d != nil {
			t.Errorf("%s: digest %x, err = %v, want errInvalidInput and no digest", name, d, err)
		}
	}
}

func TestReportData_Is64BytesAndBindsTreeSize(t *testing.T) {
	root := bytes.Repeat([]byte{0xa5}, crypto.SHA384.Size())
	for hash, want := range map[string]string{
		"SHA-384": "77146c2df43a7f50187a8d27adc4be3fb7f8cfb5b10b45d70dc89084e47d37e8cf8b3ad0f88754bcc7758e0da9a1d9c900000000000000000000000000000000",
		"SHA-512": "5e08dac31f9e4a24437389318f9137b353512e42c0f359274b5bb85d248b5e526e977d68e90b2f71c32161af531a5396e6d301eed70a82436b42c8b8f79e82ed",
	} {
		p := Params{BindingHash: hash, TreeHash: "SHA-384"}
		got, err := ReportData(p, 2, root)
		if err != nil {
			t.Fatalf("ReportData %s: %v", hash, err)
		}
		if len(got) != 64 || !bytes.Equal(got, unhex(t, want)) {
			t.Errorf("ReportData %s = %x, want %s", hash, got, want)
		}
		other, err := ReportData(p, 3, root)
		if err != nil {
			t.Fatalf("ReportData %s of three leaves: %v", hash, err)
		}
		if bytes.Equal(got, other) {
			t.Errorf("%s: trees of two and three leaves give one report data", hash)
		}
	}
}

func TestReportData_RefusesAnEmptyTreeAndARootOfAnotherHash(t *testing.T) {
	p := Params{BindingHash: "SHA-512", TreeHash: "SHA-384"}
	for name, in := range map[string]struct {
		size uint64
		root []byte
	}{
		"no leaves":    {0, make([]byte, crypto.SHA384.Size())},
		"no root":      {1, nil},
		"SHA-256 root": {1, make([]byte, crypto.SHA256.Size())},
		"SHA-512 root": {1, make([]byte, crypto.SHA512.Size())},
	} {
		if d, err := ReportData(p, in.size, in.root); !errors.Is(err, errInvalidInput) || d != nil {
			t.Errorf("%s: report data %x, err = %v, want errInvalidInput and no report data", name, d, err)
		}
	}
}

func TestQualifyingData_Vectors(t *testing.T) {
	// The report data of two leaves under SHA-512, as in the test above.
	rd := unhex(t, "5e08dac31f9e4a24437389318f9137b353512e42c0f359274b5bb85d248b5e526e977d68e90b2f71c32161af531a5396e6d301eed70a82436b42c8b8f79e82ed")
	for bank, want := range map[crypto.Hash]string{
		crypto.SHA256: "bba7ff13202b3d23adeaaee235f28a6b473ab390cc00d591efbedfe110713af2",
		crypto.SHA384: "1899f5c809918aa093eef18134019732fb66c12728a09dc2011a530d7883047cf9cbd5ab490c7f187b987bea84100cc4",
		crypto.SHA512: "52d094dc0a77c9d310742df2f54a7f4b58dd1f28038de5f1478bbd70c8fa2339526b8b4fecb2b6a5c82df2917338a9f029bb63360916db6708f2ff5ec952c5f1",
	} {
		got, err := QualifyingData(rd, bank)
		if err != nil {
			t.Fatalf("QualifyingData %v: %v", bank, err)
		}
		if !bytes.Equal(got, unhex(t, want)) {
			t.Errorf("QualifyingData %v = %x, want %s", bank, got, want)
		}
	}
}

func TestQualifyingData_RefusesSHA1Bank(t *testing.T) {
	rd := make([]byte, 64)
	for _, bank := range []crypto.Hash{crypto.SHA1, crypto.MD5, 0} {
		if d, err := QualifyingData(rd, bank); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) || d != nil {
			t.Errorf("bank %v: qualifying data %x, err = %v, want ErrNoAllowedAlgorithm", bank, d, err)
		}
	}
}

func TestQualifyingData_RefusesReportDataOfAnotherLength(t *testing.T) {
	for _, n := range []int{0, 48, 63, 65} {
		if d, err := QualifyingData(make([]byte, n), crypto.SHA256); !errors.Is(err, errInvalidInput) || d != nil {
			t.Errorf("%d bytes: qualifying data %x, err = %v, want errInvalidInput", n, d, err)
		}
	}
}
