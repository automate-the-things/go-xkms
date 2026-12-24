package vmevidence_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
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

// recipientKey is the key testBinding binds; otherRecipientKey is another.
var recipientKey, otherRecipientKey = mustP256(), mustP256()

func mustP256() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

// testBinding binds testNonce, a protocol and recipientKey.
func testBinding() vmevidence.SNPBinding {
	return vmevidence.SNPBinding{Challenge: testNonce, Protocol: "ek-issuance/v1", RecipientKey: &recipientKey.PublicKey}
}

// boundData is the REPORT_DATA testBinding names.
func boundData(t *testing.T) []byte {
	t.Helper()
	rd, err := testBinding().ReportData()
	if err != nil {
		t.Fatalf("ReportData: %v", err)
	}
	return rd[:]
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
		TCBFloors:    map[string]vmevidence.SNPTCB{"Milan": testFloor()},
		HostData:     hostData(),
	}
}

// testFloor is a floor equal to the fixture's reported TCB.
func testFloor() vmevidence.SNPTCB {
	return vmevidence.SNPTCB{Bootloader: tcbBoot, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode}
}

// editFloor edits ref's Milan floor, the fixture chain's product.
func editFloor(ref *vmevidence.SNPReference, edit func(f *vmevidence.SNPTCB)) {
	floor := ref.TCBFloors["Milan"]
	edit(&floor)
	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": floor}
}

// genoaLeaf is the default leaf under an ARK-Genoa root.
func genoaLeaf() leafSpec {
	spec := defaultLeaf()
	spec.rootName = &pkix.Name{CommonName: "ARK-Genoa", Organization: []string{"Advanced Micro Devices"}}
	return spec
}

func TestAppraiseSNP_HoldsAReportToItsOwnProductsFloor(t *testing.T) {
	milan := newSNPFixture(t, defaultLeaf())
	genoa := newSNPFixture(t, genoaLeaf())
	// Both ARKs installed: a Genoa chain verifies, and must be held to the
	// Genoa floor, not to the lower Milan one its SPLs clear.
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, milan.ark, genoa.ark))
	report := snpReportWith(t, genoa, boundData(t), withHostData)

	ref := snpReference()
	high := testFloor()
	high.SNP = tcbSnp + 1
	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": testFloor(), "Genoa": high}
	if _, err := v.AppraiseSNP(context.Background(), report, genoa.chain(), testBinding(), ref); !errors.Is(err, vmevidence.ErrTCBBelowFloor) {
		t.Fatalf("Genoa report under a Genoa floor above it: error = %v, want ErrTCBBelowFloor", err)
	}

	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": testFloor()}
	if _, err := v.AppraiseSNP(context.Background(), report, genoa.chain(), testBinding(), ref); !errors.Is(err, vmevidence.ErrReference) {
		t.Fatalf("Genoa report with only a Milan floor: error = %v, want ErrReference", err)
	}

	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": high, "Genoa": testFloor()}
	got, err := v.AppraiseSNP(context.Background(), report, genoa.chain(), testBinding(), ref)
	if err != nil {
		t.Fatalf("Genoa report at the Genoa floor: %v", err)
	}
	if got.Product != "Genoa" {
		t.Errorf("Product = %q, want Genoa", got.Product)
	}
	got, err = v.AppraiseSNP(context.Background(), snpReportWith(t, milan, boundData(t), withHostData), milan.chain(), testBinding(), ref)
	if !errors.Is(err, vmevidence.ErrTCBBelowFloor) || got != nil {
		t.Fatalf("Milan report under the Milan floor above it: %+v, %v, want ErrTCBBelowFloor", got, err)
	}
}

func withHostData(r []byte) { copy(r[offHostData:], hostData()) }

func TestAppraiseSNP_AffirmsAReportMeetingItsReference(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	report := snpReportWith(t, f, boundData(t), withHostData)

	got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testBinding(), snpReference())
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
	report := snpReportWith(t, f, boundData(t), func(r []byte) {
		binary.LittleEndian.PutUint32(r[offVMPL:], 2)
	})
	got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testBinding(), ref)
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
	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": {Bootloader: tcbBoot - 1, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode - 9}}
	report := snpReportWith(t, f, boundData(t), withHostData)
	got, err := v.AppraiseSNP(context.Background(), report, f.chain(), testBinding(), ref)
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
		name    string
		nonce   []byte // the report's REPORT_DATA; boundData when nil
		binding func(b *vmevidence.SNPBinding)
		edit    func(r []byte)
		ref     func(ref *vmevidence.SNPReference)
		want    error
	}{
		{name: "debug on", edit: func(r []byte) {
			binary.LittleEndian.PutUint64(r[offPolicy:], policyReserved17|policyDebug)
		}, want: vmevidence.ErrDebugPolicy},
		{name: "wrong VMPL", edit: func(r []byte) {
			binary.LittleEndian.PutUint32(r[offVMPL:], 1)
		}, want: vmevidence.ErrVMPL},
		{name: "bootloader below floor", ref: func(ref *vmevidence.SNPReference) {
			editFloor(ref, func(f *vmevidence.SNPTCB) { f.Bootloader = tcbBoot + 1 })
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "TEE below floor", ref: func(ref *vmevidence.SNPReference) {
			editFloor(ref, func(f *vmevidence.SNPTCB) { f.TEE = tcbTee + 1 })
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "SNP below floor", ref: func(ref *vmevidence.SNPReference) {
			editFloor(ref, func(f *vmevidence.SNPTCB) { f.SNP = tcbSnp + 1 })
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "microcode below floor", ref: func(ref *vmevidence.SNPReference) {
			editFloor(ref, func(f *vmevidence.SNPTCB) { f.Microcode = tcbUcode + 1 })
		}, want: vmevidence.ErrTCBBelowFloor},
		// Microcode, the highest-order byte of the packed TCB_VERSION, is
		// above its floor and the bootloader, the lowest, below it: the
		// packed reported TCB exceeds the packed floor, so a single integer
		// comparison would accept this rollback.
		{name: "bootloader below floor, microcode above", ref: func(ref *vmevidence.SNPReference) {
			editFloor(ref, func(f *vmevidence.SNPTCB) { f.Bootloader, f.Microcode = tcbBoot+1, tcbUcode-1 })
		}, want: vmevidence.ErrTCBBelowFloor},
		{name: "REPORT_DATA mismatch", nonce: otherNonce, want: vmevidence.ErrNonceMismatch},
		// The report binds testBinding's key: the same report presented
		// with any other key, challenge or protocol is refused.
		{name: "another recipient key", binding: func(b *vmevidence.SNPBinding) {
			b.RecipientKey = &otherRecipientKey.PublicKey
		}, want: vmevidence.ErrNonceMismatch},
		{name: "another challenge", binding: func(b *vmevidence.SNPBinding) {
			b.Challenge = otherNonce
		}, want: vmevidence.ErrNonceMismatch},
		{name: "another protocol", binding: func(b *vmevidence.SNPBinding) {
			b.Protocol = "other/v1"
		}, want: vmevidence.ErrNonceMismatch},
		// A nonce-only REPORT_DATA, as Verify accepts, binds no key.
		{name: "nonce-only REPORT_DATA", nonce: testNonce, want: vmevidence.ErrNonceMismatch},
		{name: "no recipient key", binding: func(b *vmevidence.SNPBinding) {
			b.RecipientKey = nil
		}, want: vmevidence.ErrUnbound},
		{name: "short challenge", binding: func(b *vmevidence.SNPBinding) {
			b.Challenge = testNonce[:15]
		}, want: vmevidence.ErrUnbound},
		{name: "no protocol", binding: func(b *vmevidence.SNPBinding) {
			b.Protocol = ""
		}, want: vmevidence.ErrUnbound},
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
			ref.TCBFloors = nil
		}, want: vmevidence.ErrReference},
		{name: "zero TCB floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": {}}
		}, want: vmevidence.ErrReference},
		{name: "no TCB floor for the chain's product", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloors = map[string]vmevidence.SNPTCB{"Genoa": testFloor()}
		}, want: vmevidence.ErrReference},
		{name: "short host data", ref: func(ref *vmevidence.SNPReference) {
			ref.HostData = hostData()[:16]
		}, want: vmevidence.ErrReference},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			nonce := boundData(t)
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
			binding := testBinding()
			if tc.binding != nil {
				tc.binding(&binding)
			}
			got, err := v.AppraiseSNP(context.Background(), report, f.chain(), binding, ref)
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
	report := snpReportWith(t, f, boundData(t), withHostData)
	if _, err := v.AppraiseSNP(context.Background(), report, f.chain(), testBinding(), snpReference()); !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("AppraiseSNP error = %v, want ErrChain", err)
	}
	report[0x90] ^= 1 // a signed byte: the measurement
	v = newVerifier(t, newRoots(truststore.PurposeVMVendor, f.ark))
	if _, err := v.AppraiseSNP(context.Background(), report, f.chain(), testBinding(), snpReference()); !errors.Is(err, vmevidence.ErrEvidenceSignature) {
		t.Fatalf("AppraiseSNP error = %v, want ErrEvidenceSignature", err)
	}
}
