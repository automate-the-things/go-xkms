package vmevidence_test

import (
	"bytes"
	"context"
	"crypto/elliptic"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

var testNonce = []byte("vm-evidence-nonce")

func snpEvidence(report []byte) enclave.Evidence {
	return enclave.Evidence{Format: confidentialvm.FormatSEVSNPReport, Data: report}
}

func newVerifier(t *testing.T, roots truststore.PurposeLister) *vmevidence.Verifier {
	t.Helper()
	v, err := vmevidence.NewVerifier(roots)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

func TestVerifySNP_AcceptsAReportChainedToAStoredRoot(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))

	res, err := v.Verify(context.Background(), snpEvidence(f.report(t, testNonce)), f.chain(), testNonce)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if res.Format != confidentialvm.FormatSEVSNPReport {
		t.Errorf("Format = %q, want %q", res.Format, confidentialvm.FormatSEVSNPReport)
	}
	var want [64]byte
	copy(want[:], testNonce)
	if res.ReportData != want {
		t.Errorf("ReportData = %x, want %x", res.ReportData, want)
	}
	if !bytes.Equal(res.Measurement, measurement()) {
		t.Errorf("Measurement = %x, want %x", res.Measurement, measurement())
	}
	if res.ReportedTCB != testTCB() {
		t.Errorf("ReportedTCB = %#x, want %#x", res.ReportedTCB, testTCB())
	}
	if !bytes.Equal(res.ChipID, f.chipID[:]) {
		t.Errorf("ChipID = %x, want %x", res.ChipID, f.chipID)
	}
	if res.Leaf == nil || !bytes.Equal(res.Leaf.Raw, f.leaf.Raw) {
		t.Error("Leaf is not the VCEK of the chain")
	}
}

func TestVerifySNP_RefusesAChainAnchoredOnAnIntelNamedRoot(t *testing.T) {
	for _, name := range []pkix.Name{
		{CommonName: "Intel SGX Root CA", Organization: []string{"Intel Corporation"}},
		{CommonName: "ARK-Milan", Organization: []string{"Not AMD"}},
		{CommonName: "Milan", Organization: []string{"Advanced Micro Devices"}},
	} {
		t.Run(name.String(), func(t *testing.T) {
			spec := defaultLeaf()
			spec.rootName = &name
			f := newSNPFixture(t, spec)
			v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
			_, err := v.Verify(context.Background(), snpEvidence(f.report(t, testNonce)), f.chain(), testNonce)
			if !errors.Is(err, vmevidence.ErrChain) {
				t.Fatalf("err = %v, want ErrChain for an SNP chain under %s", err, name)
			}
		})
	}
}

func TestVerifySNP_AcceptsAVLEKReport(t *testing.T) {
	spec := defaultLeaf()
	spec.vlek = true
	f := newSNPFixture(t, spec)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))

	report := f.sign(t, f.unsignedReport(testNonce, signingKeyVLEK))
	if _, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), testNonce); err != nil {
		t.Fatalf("Verify of a VLEK report: %v", err)
	}
}

func TestVerifySNP_RefusesEachAlteredSignedByte(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	good := f.report(t, testNonce)

	// One byte in each signed field, apart from the three the verifier
	// reads before the signature (version, algorithm, flags), plus the
	// last signed byte and the signature itself.
	offsets := []int{0x04, 0x08, 0x10, 0x20, 0x30, 0x38, 0x40, 0x50, 0x8F, 0x90, 0xC0, 0xE0,
		0x110, 0x140, 0x160, 0x180, 0x186, 0x188, 0x1A0, 0x1DF, 0x1E0, 0x29F, offSignature, offSignature + sigComponentSize}
	for _, off := range offsets {
		t.Run(fmt.Sprintf("%#x", off), func(t *testing.T) {
			report := bytes.Clone(good)
			report[off] ^= 0x01
			_, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), testNonce)
			if !errors.Is(err, vmevidence.ErrEvidenceSignature) {
				t.Fatalf("Verify of a report altered at %#x: err = %v, want ErrEvidenceSignature", off, err)
			}
		})
	}
}

func TestVerifySNP_RefusesWithoutAVMVendorRoot(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	report := f.report(t, testNonce)
	for _, tc := range []struct {
		name  string
		roots *fakeRoots
	}{
		{"ARK as tpm-manufacturer", newRoots(truststore.PurposeTPMManufacturer, f.ark)},
		{"ARK quarantined as synced", newRoots(truststore.PurposeSynced, f.ark)},
		{"ARK as general", newRoots(truststore.PurposeGeneral, f.ark)},
		{"no root", newRoots(truststore.PurposeVMVendor)},
		{"another vm-vendor root", newRoots(truststore.PurposeVMVendor, otherRoot(t))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, tc.roots)
			_, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), testNonce)
			if !errors.Is(err, vmevidence.ErrChain) {
				t.Fatalf("err = %v, want ErrChain", err)
			}
		})
	}
}

func TestVerifySNP_ReadsTheStoreOnEveryCall(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	roots := newRoots(truststore.PurposeVMVendor, f.ark)
	v := newVerifier(t, roots)
	report := f.report(t, testNonce)

	if _, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), testNonce); err != nil {
		t.Fatalf("first Verify: %v", err)
	}
	roots.set(truststore.PurposeSynced, f.ark) // quarantined after the first call
	_, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), testNonce)
	if !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("Verify after the root left vm-vendor: err = %v, want ErrChain", err)
	}
	if roots.reads != 2 {
		t.Errorf("store reads = %d, want 2 (one per call)", roots.reads)
	}
}

func TestVerifySNP_RefusesAStoreError(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	roots := newRoots(truststore.PurposeVMVendor, f.ark)
	roots.err = errStoreDown
	v := newVerifier(t, roots)

	_, err := v.Verify(context.Background(), snpEvidence(f.report(t, testNonce)), f.chain(), testNonce)
	if !errors.Is(err, vmevidence.ErrChain) || !errors.Is(err, errStoreDown) {
		t.Fatalf("err = %v, want ErrChain wrapping the store error", err)
	}
}

func TestVerifySNP_IgnoresARootInTheChain(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor))
	chain := append(f.chain(), f.ark.Raw)

	_, err := v.Verify(context.Background(), snpEvidence(f.report(t, testNonce)), chain, testNonce)
	if !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("err = %v, want ErrChain (a supplied root anchors nothing)", err)
	}
}

func TestVerifySNP_RefusesABadChain(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	report := f.report(t, testNonce)
	for _, tc := range []struct {
		name  string
		chain [][]byte
	}{
		{"empty", nil},
		{"leaf only", [][]byte{f.leaf.Raw}},
		{"not DER", [][]byte{[]byte("not a certificate"), f.ask.Raw}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), snpEvidence(report), tc.chain, testNonce)
			if !errors.Is(err, vmevidence.ErrChain) {
				t.Fatalf("err = %v, want ErrChain", err)
			}
		})
	}
}

func TestVerifySNP_RefusesALeafForAnotherChipOrTCB(t *testing.T) {
	base := newSNPFixture(t, defaultLeaf())
	for _, tc := range []struct {
		name   string
		mutate func(*leafSpec)
		key    uint32
		report func(r []byte)
	}{
		{"another chip", func(s *leafSpec) { s.chipID[0] ^= 0xFF }, signingKeyVCEK, nil},
		{"bootloader SPL", func(s *leafSpec) { s.boot++ }, signingKeyVCEK, nil},
		{"TEE SPL", func(s *leafSpec) { s.tee++ }, signingKeyVCEK, nil},
		{"SNP SPL", func(s *leafSpec) { s.snp-- }, signingKeyVCEK, nil},
		{"microcode SPL", func(s *leafSpec) { s.ucode-- }, signingKeyVCEK, nil},
		{"VCEK report signed by a VLEK", func(s *leafSpec) { s.vlek = true }, signingKeyVCEK, nil},
		{"VLEK report signed by a VCEK", func(*leafSpec) {}, signingKeyVLEK, nil},
		{"masked chip ID", func(*leafSpec) {}, signingKeyVCEK, func(r []byte) { clear(r[offChipID : offChipID+64]) }},
		{"Turin TCB layout", func(*leafSpec) {}, signingKeyVCEK, func(r []byte) { r[offCPUIDFamily] = 0x1A }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := defaultLeaf()
			tc.mutate(&spec)
			f := newSNPFixture(t, spec)
			f.chipID = base.chipID // the report names the guest's own chip
			r := f.unsignedReport(testNonce, tc.key)
			if tc.report != nil {
				tc.report(r)
			}
			v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
			_, err := v.Verify(context.Background(), snpEvidence(f.sign(t, r)), f.chain(), testNonce)
			if !errors.Is(err, vmevidence.ErrBinding) {
				t.Fatalf("err = %v, want ErrBinding", err)
			}
		})
	}
}

func TestVerifySNP_RefusesAnotherNonce(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	report := f.report(t, testNonce)
	long := bytes.Repeat([]byte{0x01}, 65)
	for _, nonce := range [][]byte{[]byte("another nonce"), testNonce[:len(testNonce)-1], nil, long} {
		_, err := v.Verify(context.Background(), snpEvidence(report), f.chain(), nonce)
		if !errors.Is(err, vmevidence.ErrNonceMismatch) {
			t.Errorf("Verify with nonce %q: err = %v, want ErrNonceMismatch", nonce, err)
		}
	}
}

// TestVerifySNP_AcceptsTheReportVersionsItReads holds the SEV-SNP report
// versions the stored-format inventory lists: 2 (no CPUID fields, reserved
// bytes zero) and 3. Versions 1 and 4 are refused by
// TestVerifySNP_RefusesMalformedReports.
func TestVerifySNP_AcceptsTheReportVersionsItReads(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	for _, version := range []uint32{2, 3} {
		t.Run(fmt.Sprintf("version %d", version), func(t *testing.T) {
			r := f.unsignedReport(testNonce, signingKeyVCEK)
			binary.LittleEndian.PutUint32(r[offVersion:], version)
			if version == 2 {
				r[offCPUIDFamily] = 0
			}
			if _, err := v.Verify(context.Background(), snpEvidence(f.sign(t, r)), f.chain(), testNonce); err != nil {
				t.Fatalf("Verify: %v", err)
			}
		})
	}
}

func TestVerifySNP_RefusesMalformedReports(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	signed := func(mutate func([]byte)) []byte {
		r := f.unsignedReport(testNonce, signingKeyVCEK)
		mutate(r)
		return f.sign(t, r)
	}
	for _, tc := range []struct {
		name   string
		report []byte
		want   error
	}{
		{"short", f.report(t, testNonce)[:reportSize-1], vmevidence.ErrMalformedEvidence},
		{"long", append(f.report(t, testNonce), 0), vmevidence.ErrMalformedEvidence},
		{"version 1", signed(func(r []byte) { binary.LittleEndian.PutUint32(r[offVersion:], 1) }), vmevidence.ErrMalformedEvidence},
		{"version 4", signed(func(r []byte) { binary.LittleEndian.PutUint32(r[offVersion:], 4) }), vmevidence.ErrMalformedEvidence},
		{"algorithm 2", signed(func(r []byte) { binary.LittleEndian.PutUint32(r[offSigAlgo:], 2) }), vmevidence.ErrMalformedEvidence},
		{"no signing key", signed(func(r []byte) { binary.LittleEndian.PutUint32(r[offFlags:], signingKeyNone<<2) }), vmevidence.ErrEvidenceSignature},
		{"reserved signing key", signed(func(r []byte) { binary.LittleEndian.PutUint32(r[offFlags:], 2<<2) }), vmevidence.ErrEvidenceSignature},
		{"chip key masked", signed(func(r []byte) { r[offFlags] |= 0x02 }), vmevidence.ErrEvidenceSignature},
		{"signature high bytes", func() []byte {
			r := f.report(t, testNonce)
			r[offSignature+p384Size] = 0x01
			return r
		}(), vmevidence.ErrEvidenceSignature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), snpEvidence(tc.report), f.chain(), testNonce)
			if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestVerifySNP_RefusesALeafKeyThatIsNotP384(t *testing.T) {
	spec := defaultLeaf()
	spec.curve = elliptic.P256()
	f := newSNPFixture(t, spec)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))

	_, err := v.Verify(context.Background(), snpEvidence(f.report(t, testNonce)), f.chain(), testNonce)
	if !errors.Is(err, vmevidence.ErrEvidenceSignature) {
		t.Fatalf("err = %v, want ErrEvidenceSignature", err)
	}
}
