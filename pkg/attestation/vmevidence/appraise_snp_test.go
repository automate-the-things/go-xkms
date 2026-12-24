package vmevidence_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
)

// SEV-SNP report fields the appraisal reads, written out independently of
// the code.
const (
	offPolicy   = 0x08
	offVMPL     = 0x30
	offHostData = 0xC0

	policyReserved17 = 1 << 17 // must be one
	policyDebug      = 1 << 19
)

// snpReportWith builds a VCEK-signed report over nonce whose unsigned bytes
// edit has changed.
func snpReportWith(t *testing.T, f *snpFixture, nonce []byte, edit func(r []byte)) []byte {
	t.Helper()
	r := f.unsignedReport(nonce, signingKeyVCEK)
	binary.LittleEndian.PutUint64(r[offPolicy:], policyReserved17)
	if edit != nil {
		edit(r)
	}
	return f.sign(t, r)
}

func hostData() []byte {
	return bytes.Repeat([]byte{0xA5}, 32)
}

// snpReference accepts the fixture's report: its measurement, VMPL 0, a
// floor at the test TCB and its host data.
func snpReference() vmevidence.SNPReference {
	return vmevidence.SNPReference{
		Measurements: [][]byte{bytes.Repeat([]byte{0x01}, 48), measurement()},
		VMPL:         0,
		TCBFloor:     vmevidence.SNPTCB{Bootloader: tcbBoot, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode},
		HostData:     hostData(),
	}
}

func withHostData(r []byte) { copy(r[offHostData:], hostData()) }

func TestAppraiseSNP_AffirmsAReportMeetingItsReference(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	report := snpReportWith(t, f, testNonce, withHostData)

	got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, snpReference())
	if err != nil {
		t.Fatalf("AppraiseSNP: %v", err)
	}
	want := vmevidence.SNPTCB{Bootloader: tcbBoot, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode}
	if got.TCB != want {
		t.Errorf("TCB = %+v, want %+v", got.TCB, want)
	}
	if got.VMPL != 0 {
		t.Errorf("VMPL = %d, want 0", got.VMPL)
	}
	if got.Result == nil || !bytes.Equal(got.Result.Measurement, measurement()) {
		t.Error("Result does not carry the report's measurement")
	}
}

func TestAppraiseSNP_AffirmsWithoutHostDataWhenTheReferenceNamesNone(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	ref := snpReference()
	ref.HostData = nil
	ref.VMPL = 2
	report := snpReportWith(t, f, testNonce, func(r []byte) {
		binary.LittleEndian.PutUint32(r[offVMPL:], 2)
	})
	got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, ref)
	if err != nil {
		t.Fatalf("AppraiseSNP: %v", err)
	}
	if got.VMPL != 2 {
		t.Errorf("VMPL = %d, want 2", got.VMPL)
	}
}

func TestAppraiseSNP_AffirmsATCBAboveTheFloor(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	ref := snpReference()
	// Every SPL at or above its floor, the bootloader and microcode
	// strictly above.
	ref.TCBFloor = vmevidence.SNPTCB{Bootloader: tcbBoot - 1, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode - 9}
	report := snpReportWith(t, f, testNonce, withHostData)
	got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, ref)
	if err != nil {
		t.Fatalf("AppraiseSNP: %v", err)
	}
	want := vmevidence.SNPTCB{Bootloader: tcbBoot, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode}
	if got.TCB != want {
		t.Errorf("TCB = %+v, want the reported %+v", got.TCB, want)
	}
}

func TestAppraiseSNP_Refuses(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	otherNonce := bytes.Repeat([]byte{0xEE}, 32)

	cases := []struct {
		name  string
		nonce []byte // the report's REPORT_DATA; testNonce when nil
		edit  func(r []byte)
		ref   func(ref *vmevidence.SNPReference)
		want  error
	}{
		{name: "debug on", edit: func(r []byte) {
			binary.LittleEndian.PutUint64(r[offPolicy:], policyReserved17|policyDebug)
		}, want: vmevidence.ErrDebugPolicy},
		{name: "wrong VMPL", edit: func(r []byte) {
			binary.LittleEndian.PutUint32(r[offVMPL:], 1)
		}, want: vmevidence.ErrVMPL},
		{name: "bootloader below floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloor.Bootloader = tcbBoot + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "TEE below floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloor.TEE = tcbTee + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "SNP below floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloor.SNP = tcbSnp + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "microcode below floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloor.Microcode = tcbUcode + 1
		}, want: vmevidence.ErrTCBBelowFloor},
		// Microcode, the highest-order byte of the packed TCB_VERSION, is
		// above its floor and the bootloader, the lowest, below it: the
		// packed reported TCB exceeds the packed floor, so a single integer
		// comparison would accept this rollback.
		{name: "bootloader below floor, microcode above", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloor.Bootloader = tcbBoot + 1
			ref.TCBFloor.Microcode = tcbUcode - 1
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "REPORT_DATA mismatch", nonce: otherNonce, want: vmevidence.ErrNonceMismatch},
		{name: "unknown measurement", ref: func(ref *vmevidence.SNPReference) {
			ref.Measurements = [][]byte{bytes.Repeat([]byte{0x02}, 48)}
		}, want: vmevidence.ErrMeasurement},
		{name: "other host data", ref: func(ref *vmevidence.SNPReference) {
			ref.HostData = bytes.Repeat([]byte{0x5A}, 32)
		}, want: vmevidence.ErrHostData},
		{name: "no measurement", ref: func(ref *vmevidence.SNPReference) {
			ref.Measurements = nil
		}, want: vmevidence.ErrReference},
		{name: "short measurement", ref: func(ref *vmevidence.SNPReference) {
			ref.Measurements = [][]byte{measurement()[:32]}
		}, want: vmevidence.ErrReference},
		{name: "no TCB floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloor = vmevidence.SNPTCB{}
		}, want: vmevidence.ErrReference},
		{name: "short host data", ref: func(ref *vmevidence.SNPReference) {
			ref.HostData = hostData()[:16]
		}, want: vmevidence.ErrReference},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := testNonce
			if tc.nonce != nil {
				nonce = tc.nonce
			}
			report := snpReportWith(t, f, nonce, func(r []byte) {
				withHostData(r)
				if tc.edit != nil {
					tc.edit(r)
				}
			})
			ref := snpReference()
			if tc.ref != nil {
				tc.ref(&ref)
			}
			got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, ref)
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseSNP error = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Errorf("AppraiseSNP returned %+v with a refusal", got)
			}
		})
	}
}

func TestAppraiseSNP_RefusesWhatVerifyRefuses(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, otherRoot(t)))
	report := snpReportWith(t, f, testNonce, withHostData)
	if _, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, snpReference()); !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("AppraiseSNP error = %v, want ErrChain", err)
	}
	report[0x90] ^= 1 // a signed byte: the measurement
	v = newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	if _, err := v.AppraiseSNP(context.Background(), report, f.chain(), testNonce, snpReference()); !errors.Is(err, vmevidence.ErrEvidenceSignature) {
		t.Fatalf("AppraiseSNP error = %v, want ErrEvidenceSignature", err)
	}
}
