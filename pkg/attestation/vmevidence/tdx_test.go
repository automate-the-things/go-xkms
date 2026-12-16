package vmevidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

func TestVerifyTDX_AcceptsAQuoteChainedToAStoredRoot(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	q := f.quote(t, testNonce)

	// The chain comes from the quote; a caller may also pass the same one.
	for _, chain := range [][][]byte{nil, f.chainDER()} {
		res, err := v.Verify(context.Background(), tdxEvidence(q), chain, testNonce)
		if err != nil {
			t.Fatalf("Verify (caller chain of %d): %v", len(chain), err)
		}
		if res.Format != confidentialvm.FormatTDXQuote {
			t.Errorf("Format = %q, want %q", res.Format, confidentialvm.FormatTDXQuote)
		}
		var wantRD [64]byte
		copy(wantRD[:], testNonce)
		if res.ReportData != wantRD {
			t.Errorf("ReportData = %x, want %x", res.ReportData, wantRD)
		}
		if !bytes.Equal(res.Measurement, tdxMRTD()) {
			t.Errorf("Measurement = %x, want the MRTD %x", res.Measurement, tdxMRTD())
		}
		if res.ReportedTCB != 0 || res.ChipID != nil {
			t.Errorf("ReportedTCB = %d, ChipID = %x; want 0 and nil for a TDX quote", res.ReportedTCB, res.ChipID)
		}
		if res.Leaf == nil || !res.Leaf.Equal(f.pck) {
			t.Errorf("Leaf is not the PCK certificate")
		}
	}
}

func TestVerifyTDX_RefusesEachAlteredSignedByte(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	good := f.quote(t, testNonce)

	offsets := []int{
		8, 12, 27, 28, tdxHeaderSize - 1, // header: reserved, QE vendor ID, user data
		tdxOffBody, tdxOffMRTD, tdxOffMRTD + tdxMRTDLen - 1, tdxOffReportData, tdxOffSigDataLen - 1, // TD report body
		tdxOffQuoteSig, tdxOffQuoteSig + 31, tdxOffQuoteSig + 32, tdxOffQuoteSig + 63, // quote signature
		tdxOffQEReport, tdxOffQEReport + 64, tdxOffQEReport + tdxQEOffReportData, tdxOffQEReportSig - 1, // QE report
		tdxOffQEReportSig, tdxOffQEReportSig + 63, // QE report signature
	}
	for _, off := range offsets {
		t.Run(fmt.Sprintf("offset %#x", off), func(t *testing.T) {
			q := bytes.Clone(good)
			q[off] ^= 0x01
			_, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce)
			if !errors.Is(err, vmevidence.ErrEvidenceSignature) {
				t.Fatalf("err = %v, want ErrEvidenceSignature", err)
			}
		})
	}
}

func TestVerifyTDX_RefusesAQEReportNotBoundToTheAttestationKey(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	other := newTDXFixture(t)
	auth := []byte("qe-authentication-data-0123456789")

	overKey := sha256.Sum256(append(attKeyRaw(other.attKey), auth...))
	overAuth := sha256.Sum256(append(attKeyRaw(f.attKey), []byte("other-auth-data")...))
	bound := sha256.Sum256(append(attKeyRaw(f.attKey), auth...))
	for _, tc := range []struct {
		name string
		rd   [64]byte
	}{
		{"hash over another attestation key", func() (r [64]byte) { copy(r[:], overKey[:]); return }()},
		{"hash over other authentication data", func() (r [64]byte) { copy(r[:], overAuth[:]); return }()},
		{"upper half not zero", func() (r [64]byte) { copy(r[:], bound[:]); r[63] = 1; return }()},
		{"all zero", [64]byte{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rd := tc.rd
			q := f.quote(t, testNonce, func(p *quoteParts) { p.authData = auth; p.qeReportData = &rd })
			_, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce)
			if !errors.Is(err, vmevidence.ErrBinding) {
				t.Fatalf("err = %v, want ErrBinding", err)
			}
		})
	}
}

func TestVerifyTDX_RefusesWithoutAVMVendorRoot(t *testing.T) {
	f := newTDXFixture(t)
	q := f.quote(t, testNonce)
	for _, tc := range []struct {
		name  string
		roots *fakeRoots
		chain [][]byte
	}{
		{"root as tpm-manufacturer", newRoots(truststore.PurposeTPMManufacturer, f.root), nil},
		{"root quarantined as synced", newRoots(truststore.PurposeSynced, f.root), nil},
		{"no root", newRoots(truststore.PurposeVMVendor), nil},
		{"another vm-vendor root", newRoots(truststore.PurposeVMVendor, newTDXFixture(t).root), nil},
		{"a caller chain other than the quote's", newRoots(truststore.PurposeVMVendor, f.root), newTDXFixture(t).chainDER()},
		{"a caller chain cut short", newRoots(truststore.PurposeVMVendor, f.root), f.chainDER()[:2]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := newVerifier(t, tc.roots)
			_, err := v.Verify(context.Background(), tdxEvidence(q), tc.chain, testNonce)
			if !errors.Is(err, vmevidence.ErrChain) {
				t.Fatalf("err = %v, want ErrChain", err)
			}
		})
	}
}

func TestVerifyTDX_RefusesAnotherNonce(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	q := f.quote(t, testNonce)
	for _, nonce := range [][]byte{[]byte("another-nonce"), testNonce[:len(testNonce)-1], nil, make([]byte, 65)} {
		_, err := v.Verify(context.Background(), tdxEvidence(q), nil, nonce)
		if !errors.Is(err, vmevidence.ErrNonceMismatch) {
			t.Errorf("Verify with nonce %q: err = %v, want ErrNonceMismatch", nonce, err)
		}
	}
}

func TestVerifyTDX_RefusesMalformedQuotes(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	good := f.quote(t, testNonce)
	part := func(m func(*quoteParts)) []byte { return f.quote(t, testNonce, m) }
	crlBlock := pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: []byte{0x30, 0x00}})
	for _, tc := range []struct {
		name string
		q    []byte
	}{
		{"empty", nil},
		{"header only", good[:tdxHeaderSize]},
		{"no signature data", good[:tdxOffSigData]},
		{"signature data cut short", good[:len(good)-1]},
		{"trailing byte", append(bytes.Clone(good), 0)},
		{"signature data length too large", func() []byte {
			q := bytes.Clone(good)
			binary.LittleEndian.PutUint32(q[tdxOffSigDataLen:], uint32(len(q)))
			return q
		}()},
		{"certification data size too large", func() []byte {
			q := bytes.Clone(good)
			binary.LittleEndian.PutUint32(q[tdxOffCertSize:], uint32(len(q)))
			return q
		}()},
		{"version 3", part(func(p *quoteParts) { p.version = 3 })},
		{"version 5", part(func(p *quoteParts) { p.version = 5 })},
		{"attestation key type 3 (P-384)", part(func(p *quoteParts) { p.keyType = 3 })},
		{"TEE type SGX", part(func(p *quoteParts) { p.teeType = 0 })},
		{"certification data type 5 at the top", part(func(p *quoteParts) { p.certType = tdxCertPCKChain })},
		{"inner certification data type 3", part(func(p *quoteParts) { p.innerType = 3 })},
		{"PCK chain with no PEM block", part(func(p *quoteParts) { p.pckChain = []byte("no certificates here") })},
		{"PCK chain with a block that is not a certificate", part(func(p *quoteParts) {
			p.pckChain = append(f.pckChain(), crlBlock...)
		})},
		{"PCK chain with text before the first block", part(func(p *quoteParts) {
			p.pckChain = append([]byte("junk\n"), f.pckChain()...)
		})},
		{"PCK chain with text between blocks", part(func(p *quoteParts) {
			leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.pck.Raw})
			p.pckChain = append(append(leaf, []byte("junk\n")...), f.pckChain()[len(leaf):]...)
		})},
		{"PCK chain with a block with headers", part(func(p *quoteParts) {
			leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: map[string]string{"Note": "x"}, Bytes: f.pck.Raw})
			p.pckChain = append(leaf, f.pckChain()[len(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.pck.Raw})):]...)
		})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(context.Background(), tdxEvidence(tc.q), nil, testNonce)
			if !errors.Is(err, vmevidence.ErrMalformedEvidence) {
				t.Fatalf("err = %v, want ErrMalformedEvidence", err)
			}
		})
	}
}

func TestVerifyTDX_AcceptsPaddingAroundAndBetweenPCKBlocks(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	leaf := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.pck.Raw})
	q := f.quote(t, testNonce, func(p *quoteParts) {
		chain := append([]byte(" \r\n"), leaf...)
		chain = append(chain, []byte("\n\t")...)
		chain = append(chain, f.pckChain()[len(leaf):]...)
		p.pckChain = append(chain, 0, 0)
	})
	if _, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyTDX_RefusesAQEReportNotFromIntelsTDQE(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	for _, tc := range []struct {
		name string
		edit func(r []byte)
	}{
		{"another MRSIGNER", func(r []byte) { r[tdxQEOffMRSigner] ^= 1 }},
		{"the SGX QE's ISVPRODID 1", func(r []byte) { binary.LittleEndian.PutUint16(r[tdxQEOffISVProdID:], 1) }},
		{"MISCSELECT not zero", func(r []byte) { binary.LittleEndian.PutUint32(r[tdxQEOffMiscSelect:], 1) }},
		{"a debug QE", func(r []byte) { r[tdxQEOffAttributes] |= 0x02 }},
		{"no PROVISIONKEY", func(r []byte) { r[tdxQEOffAttributes] &^= 0x10 }},
		{"not INIT", func(r []byte) { r[tdxQEOffAttributes] &^= 0x01 }},
		{"KSS set", func(r []byte) { r[tdxQEOffAttributes] |= 0x80 }},
		{"a high FLAGS bit set", func(r []byte) { r[tdxQEOffAttributes+7] |= 0x80 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := f.quote(t, testNonce, func(p *quoteParts) { p.qeReportEdit = tc.edit })
			_, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce)
			if !errors.Is(err, vmevidence.ErrQEIdentity) {
				t.Fatalf("err = %v, want ErrQEIdentity", err)
			}
		})
	}
}

func TestVerifyTDX_AcceptsAnyXFRMAndMode64(t *testing.T) {
	f := newTDXFixture(t)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	q := f.quote(t, testNonce, func(p *quoteParts) {
		p.qeReportEdit = func(r []byte) {
			r[tdxQEOffAttributes] &^= 0x04 // MODE64BIT is masked out
			for i := tdxQEOffAttributes + 8; i < tdxQEOffAttributes+16; i++ {
				r[i] = 0xFF // XFRM is not part of the identity
			}
		}
	})
	if _, err := v.Verify(context.Background(), tdxEvidence(q), nil, testNonce); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestVerifyTDX_RefusesAChainAnchoredOnAnAMDNamedRoot(t *testing.T) {
	ark := pkix.Name{CommonName: "ARK-Milan", Organization: []string{"Advanced Micro Devices"}}
	f := newTDXFixtureUnder(t, ark)
	v := newVerifier(t, newRoots(truststore.PurposeVMVendor, f.root))
	_, err := v.Verify(context.Background(), tdxEvidence(f.quote(t, testNonce)), nil, testNonce)
	if !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("err = %v, want ErrChain for a TDX chain under an AMD ARK", err)
	}
}
