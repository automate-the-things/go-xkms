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

package gpu

import (
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recordedNonce is the requester nonce of testdata/nvidia-h100-report.hex.
const recordedNonce = "931d8dd0add203ac3d8b4fbde75e115278eefcdceac5b87671a748f32364dfcb"

// recordedMeasurements is the number of measurement blocks the recorded
// H100 report carries.
const recordedMeasurements = 64

// readPEMCerts returns the DER certificates of a PEM file in file order.
func readPEMCerts(t *testing.T, name string) [][]byte {
	t.Helper()
	rest, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	var ders [][]byte
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		ders = append(ders, b.Bytes)
	}
	if len(ders) == 0 {
		t.Fatalf("%s holds no certificate", name)
	}
	return ders
}

// recorded returns the recorded H100 report as evidence, its nonce and the
// NVIDIA Device Identity CA as the only vendor root.
func recorded(t *testing.T) (Evidence, [NonceSize]byte, *x509.CertPool) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "nvidia-h100-report.hex"))
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	report, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatalf("decode report: %v", err)
	}
	const reqLen = 37
	if len(report) <= reqLen {
		t.Fatalf("report of %d bytes", len(report))
	}
	var nonce [NonceSize]byte
	n, err := hex.DecodeString(recordedNonce)
	if err != nil {
		t.Fatal(err)
	}
	copy(nonce[:], n)
	rootDER := readPEMCerts(t, "nvidia-device-root.pem")
	root, err := x509.ParseCertificate(rootDER[0])
	if err != nil {
		t.Fatalf("parse root: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(root)
	ev := Evidence{
		Request:   report[:reqLen],
		Response:  report[reqLen:],
		CertChain: readPEMCerts(t, "nvidia-h100-chain.pem"),
	}
	return ev, nonce, roots
}

func TestVerify_RecordedH100ReportBoundToVMReportYieldsConfidentialClaims(t *testing.T) {
	ev, nonce, roots := recorded(t)
	for name, vm := range vmReports(nonce, ev) {
		t.Run(name, func(t *testing.T) {
			asked := 0
			verify := func(VMReport) error { asked++; return nil }
			claims, err := Verify(ev, vm, Options{Roots: roots, Nonce: nonce, VerifyVMReport: verify})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if claims.Profile != ClaimsProfile || !claims.VMReportVerified || asked != 1 {
				t.Fatalf("Profile %q verified %v asked %d, want %s verified once", claims.Profile, claims.VMReportVerified, asked, ClaimsProfile)
			}
			if claims.Nonce != nonce {
				t.Fatalf("Nonce %x, want %s", claims.Nonce, recordedNonce)
			}
			if len(claims.Measurements) != recordedMeasurements {
				t.Fatalf("%d measurements, want %d", len(claims.Measurements), recordedMeasurements)
			}
			for _, m := range claims.Measurements {
				if m.Class != ClassMeasured || len(m.Value) == 0 {
					t.Fatalf("measurement %d class %q value %d bytes", m.Index, m.Class, len(m.Value))
				}
			}
			if claims.Device == nil || claims.Device.Subject.CommonName != "GH100 A01 GSP FMC LF" {
				t.Fatalf("Device %v, want the GH100 GSP FMC leaf", claims.Device)
			}
			if len(claims.OpaqueData) == 0 {
				t.Fatal("no vendor opaque data")
			}
		})
	}
}

func TestVerify_RefusesRecordedH100ReportUnbound(t *testing.T) {
	ev, nonce, roots := recorded(t)
	other := nonce
	other[0] ^= 0xFF
	for name, vm := range vmReports(other, ev) {
		t.Run(name, func(t *testing.T) {
			asked := 0
			verify := func(VMReport) error { asked++; return nil }
			_, err := Verify(ev, vm, Options{Roots: roots, Nonce: nonce, VerifyVMReport: verify})
			if !errors.Is(err, ErrUnbound) {
				t.Fatalf("Verify: %v, want ErrUnbound", err)
			}
			if asked != 0 {
				t.Fatalf("VM report verifier asked %d times about an unbound report", asked)
			}
		})
	}
}

func TestVerify_RefusesRecordedH100ReportOutsideVendorRoot(t *testing.T) {
	ev, nonce, roots := recorded(t)
	vm := vmReports(nonce, ev)[VMFormatSEVSNPReport]
	// Another vendor root: the test-time root from newChain.
	if _, err := Verify(ev, vm, Options{Roots: newChain(t).roots, Nonce: nonce}); !errors.Is(err, ErrChain) {
		t.Fatalf("Verify under another root: %v, want ErrChain", err)
	}
	// The chain without its intermediates does not reach the vendor root.
	leafOnly := ev
	leafOnly.CertChain = ev.CertChain[:1]
	if _, err := Verify(leafOnly, vm, Options{Roots: roots, Nonce: nonce}); !errors.Is(err, ErrChain) {
		t.Fatalf("Verify of the leaf alone: %v, want ErrChain", err)
	}
	// A changed byte of the signed opaque data, before the 96-byte P-384
	// signature, breaks the GPU's signature.
	forged := ev
	forged.Response = append([]byte(nil), ev.Response...)
	forged.Response[len(forged.Response)-200] ^= 0x01
	if _, err := Verify(forged, vm, Options{Roots: roots, Nonce: nonce}); !errors.Is(err, ErrSignature) {
		t.Fatalf("Verify of a changed response: %v, want ErrSignature", err)
	}
}
