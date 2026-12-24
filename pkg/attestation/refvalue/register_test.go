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
	"crypto/elliptic"
	"crypto/sha512"
	"errors"
	"testing"

	"github.com/veraison/corim/comid"
	"github.com/veraison/go-cose"
	"github.com/veraison/swid"
)

// registerDigest is a distinct SHA-384 value per register name.
func registerDigest(name string) []byte {
	d := sha512.Sum384([]byte("register " + name))
	return d[:]
}

// signRegisters signs a CoRIM whose one reference value holds ms, and
// verifies it back into a Manifest.
func signRegisters(t *testing.T, ms ...*comid.Measurement) *Manifest {
	t.Helper()
	m, err := verifyRegisters(t, nil, ms...)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	return m
}

// verifyRegisters signs a CoRIM whose one reference value, a component at
// index when index is not nil, holds ms, and returns what VerifySigned
// makes of it.
func verifyRegisters(t *testing.T, index *uint64, ms ...*comid.Measurement) (*Manifest, error) {
	t.Helper()
	class := comid.NewClassOID("1.3.6.1.4.1.29377.200.2")
	class.SetVendor("Example Vendor").SetModel("Example Guest")
	class.Index = index
	measurements := comid.NewMeasurements()
	for _, m := range ms {
		measurements.AddMeasurement(m)
	}
	c := comid.NewComid().SetTagIdentity("vm-reference-values", 0).AddReferenceValue(comid.ReferenceValue{
		Environment:  comid.Environment{Class: class},
		Measurements: *measurements,
	})
	if c == nil {
		t.Fatal("comid builder rejected the reference value")
	}
	key := newKey(t, elliptic.P384())
	signed, err := Sign(context.Background(), buildUnsigned(t, *c, nil), key, cose.AlgorithmES384, "Example Reference Value Provider")
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return VerifySigned(signed, VerifyOptions{PublicKey: key.Public()})
}

// Every named register a signed CoRIM states comes back under its name,
// with its digest and its raw value.
func TestNamedRegisters_RoundTrip(t *testing.T) {
	hostData := bytes.Repeat([]byte{0xa5}, 32)
	var ms []*comid.Measurement
	for _, name := range Registers() {
		m, err := NewRegisterMeasurement(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if name == RegisterSNPHostData {
			m.SetRawValueBytes(hostData, nil)
		} else {
			m.AddDigest(swid.Sha384, registerDigest(name))
		}
		ms = append(ms, m)
	}
	// A PCR next to the registers stays a PCR.
	pcr, err := comid.NewMeasurement(uint64(0), comid.UintType)
	if err != nil {
		t.Fatalf("pcr: %v", err)
	}
	pcr.AddDigest(swid.Sha384, pcr0SHA384[:])
	manifest := signRegisters(t, append(ms, pcr)...)

	want := []string{
		RegisterSNPMeasurement, RegisterSNPHostData, RegisterTDXMRTD,
		RegisterTDXRTMR0, RegisterTDXRTMR1, RegisterTDXRTMR2, RegisterTDXRTMR3,
	}
	if got := Registers(); len(got) != len(want) {
		t.Fatalf("Registers() = %v, want %v", got, want)
	}
	regs, err := manifest.Registers()
	if err != nil {
		t.Fatalf("Registers: %v", err)
	}
	if len(regs) != len(want) {
		t.Fatalf("%d registers, want %d: %v", len(regs), len(want), regs)
	}
	for _, name := range want {
		if name == RegisterSNPHostData {
			got := regs[name]
			if len(got) != 1 || !bytes.Equal(got[0].RawValue, hostData) {
				t.Fatalf("%s = %+v, want raw value %x", name, got, hostData)
			}
			continue
		}
		digests, err := manifest.RegisterDigests(name, crypto.SHA384)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(digests) != 1 || !bytes.Equal(digests[0], registerDigest(name)) {
			t.Fatalf("%s digests = %x", name, digests)
		}
	}
	pcrs, err := manifest.PCRDigests(crypto.SHA384)
	if err != nil {
		t.Fatalf("PCRDigests: %v", err)
	}
	if len(pcrs) != 1 || len(pcrs[0]) != 1 {
		t.Fatalf("PCRDigests = %v, want PCR 0 only", pcrs)
	}
}

// A name that is not one of the registers is refused when a measurement is
// built for it, when it is asked for, and when a signed CoRIM states it.
func TestNamedRegisters_UnknownNameIsRefused(t *testing.T) {
	for _, name := range []string{"", "tdx-rtmr4", "SNP-MEASUREMENT", "snp-measurement "} {
		if _, err := NewRegisterMeasurement(name); !errors.Is(err, ErrRegisterName) {
			t.Fatalf("NewRegisterMeasurement(%q): %v, want ErrRegisterName", name, err)
		}
	}

	good, err := NewRegisterMeasurement(RegisterTDXMRTD)
	if err != nil {
		t.Fatalf("mrtd: %v", err)
	}
	good.AddDigest(swid.Sha384, registerDigest(RegisterTDXMRTD))
	if _, err := signRegisters(t, good).RegisterDigests("tdx-rtmr4", crypto.SHA384); !errors.Is(err, ErrRegisterName) {
		t.Fatalf("RegisterDigests(tdx-rtmr4): %v, want ErrRegisterName", err)
	}

	unknown, err := comid.NewMeasurement("tdx-rtmr4", comid.CCAPlatformConfigIDType)
	if err != nil {
		t.Fatalf("unknown: %v", err)
	}
	unknown.AddDigest(swid.Sha384, registerDigest("tdx-rtmr4"))
	// The signed-document entry point refuses it beside a valid register
	// and beside a valid PCR, so it is never stored.
	if m, err := verifyRegisters(t, nil, good, unknown); !errors.Is(err, ErrRegisterName) || m != nil {
		t.Fatalf("VerifySigned with tdx-rtmr4: %v, %v, want ErrRegisterName", m, err)
	}
	pcr, err := comid.NewMeasurement(uint64(0), comid.UintType)
	if err != nil {
		t.Fatalf("pcr: %v", err)
	}
	pcr.AddDigest(swid.Sha384, pcr0SHA384[:])
	if m, err := verifyRegisters(t, nil, pcr, unknown); !errors.Is(err, ErrRegisterName) || m != nil {
		t.Fatalf("VerifySigned with tdx-rtmr4 beside a PCR: %v, %v, want ErrRegisterName", m, err)
	}
	// In a component, where no register is read, an unknown name and a
	// known one are both refused.
	ordinal := uint64(1)
	for _, m := range []*comid.Measurement{unknown, good} {
		if got, err := verifyRegisters(t, &ordinal, m); !errors.Is(err, ErrRegisterName) || got != nil {
			t.Fatalf("VerifySigned with a register in a component: %v, %v, want ErrRegisterName", got, err)
		}
	}

	// A manifest built in memory is still checked by its readers.
	bad := &Manifest{ReferenceValues: []ReferenceValue{{Measurements: []Measurement{{
		Key: MeasurementKey{Kind: KeyKindCCAPlatformConfigID, String: "tdx-rtmr4"},
	}}}}}
	if _, err := bad.Registers(); !errors.Is(err, ErrRegisterName) {
		t.Fatalf("Registers with tdx-rtmr4: %v, want ErrRegisterName", err)
	}
	if _, err := bad.RegisterDigests(RegisterTDXMRTD, crypto.SHA384); !errors.Is(err, ErrRegisterName) {
		t.Fatalf("RegisterDigests beside tdx-rtmr4: %v, want ErrRegisterName", err)
	}
}

// A register digest of the wrong length for its hash, or an unsupported
// hash, is refused as a PCR's is.
func TestNamedRegisters_Errors(t *testing.T) {
	m := &Manifest{ReferenceValues: []ReferenceValue{{Measurements: []Measurement{{
		Key:     MeasurementKey{Kind: KeyKindCCAPlatformConfigID, String: RegisterTDXMRTD},
		Digests: []Digest{{Algorithm: swid.Sha384, Value: make([]byte, 20)}},
	}}}}}
	if _, err := m.RegisterDigests(RegisterTDXMRTD, crypto.SHA384); !errors.Is(err, ErrDigestLength) {
		t.Fatalf("short digest: %v", err)
	}
	if _, err := m.RegisterDigests(RegisterTDXMRTD, crypto.SHA1); !errors.Is(err, ErrUnsupportedHash) {
		t.Fatalf("sha1: %v", err)
	}
}
