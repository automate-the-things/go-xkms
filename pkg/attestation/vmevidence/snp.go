package vmevidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha512"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"fmt"
	"math/big"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// SEV-SNP ATTESTATION_REPORT layout (AMD SEV-SNP firmware ABI, table
// "ATTESTATION_REPORT Structure"). Integers are little-endian.
const (
	snpReportSize     = 0x4A0
	snpOffVersion     = 0x00
	snpOffSigAlgo     = 0x34
	snpOffFlags       = 0x48
	snpOffReportData  = 0x50
	snpOffMeasurement = 0x90
	snpMeasurementLen = 48
	snpOffReportedTCB = 0x180
	snpOffCPUIDFamily = 0x188 // version 3 and later
	snpOffChipID      = 0x1A0
	snpChipIDLen      = 64
	snpOffSignature   = 0x2A0 // also the end of the signed bytes
	snpSigComponent   = 72    // R and S, each 72 bytes little-endian
	p384ScalarLen     = 48

	snpSigAlgoECDSAP384SHA384 = 1

	snpFlagMaskChipKey = 1 << 1 // the report is not signed
	snpSigningKeyShift = 2
	snpSigningKeyMask  = 0x7
	snpSigningKeyVCEK  = 0
	snpSigningKeyVLEK  = 1

	// cpuFamilyMilanGenoa is the CPUID family of Milan and Genoa (0x19),
	// whose TCB_VERSION is bootloader, TEE, four reserved bytes, SNP and
	// microcode. Turin (0x1A) adds the FMC SPL and reorders the bytes.
	cpuFamilyMilanGenoa = 0x19
)

// AMD KDS certificate extensions (VCEK and VLEK specification).
var (
	oidBlSPL    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 1}
	oidTeeSPL   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 2}
	oidSnpSPL   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 3}
	oidUcodeSPL = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 8}
	oidHWID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
)

// verifySNP runs the V1 checks of docs/plans/2380.md in order: the report's
// form, its signing key kind, the chain, the signature, the leaf's binding
// to the report, and the nonce.
func (v *Verifier) verifySNP(report []byte, chain [][]byte, nonce []byte) (*Result, error) {
	if len(report) != snpReportSize {
		return nil, fmt.Errorf("%w: SNP report of %d bytes, want %d", ErrMalformedEvidence, len(report), snpReportSize)
	}
	if ver := binary.LittleEndian.Uint32(report[snpOffVersion:]); ver != 2 && ver != 3 {
		return nil, fmt.Errorf("%w: SNP report version %d", ErrMalformedEvidence, ver)
	}
	if algo := binary.LittleEndian.Uint32(report[snpOffSigAlgo:]); algo != snpSigAlgoECDSAP384SHA384 {
		return nil, fmt.Errorf("%w: SNP signature algorithm %d", ErrMalformedEvidence, algo)
	}
	flags := binary.LittleEndian.Uint32(report[snpOffFlags:])
	if flags&snpFlagMaskChipKey != 0 {
		return nil, fmt.Errorf("%w: the chip key is masked, the report is unsigned", ErrEvidenceSignature)
	}
	signingKey := (flags >> snpSigningKeyShift) & snpSigningKeyMask
	if signingKey != snpSigningKeyVCEK && signingKey != snpSigningKeyVLEK {
		return nil, fmt.Errorf("%w: SNP signing key %d", ErrEvidenceSignature, signingKey)
	}

	paths, err := v.verifyChain(v.withCachedAMDCertificates(chain), confidentialvm.FormatSEVSNPReport)
	if err != nil {
		return nil, err
	}
	leaf := paths[0][0] // every path starts at the leaf
	if err := verifySNPSignature(leaf, report); err != nil {
		return nil, err
	}
	if err := checkSNPBinding(leaf, report, signingKey); err != nil {
		return nil, err
	}
	if err := checkNonce(report[snpOffReportData:snpOffReportData+reportDataSize], nonce); err != nil {
		return nil, err
	}

	res := &Result{
		Format:      confidentialvm.FormatSEVSNPReport,
		Measurement: bytes.Clone(report[snpOffMeasurement : snpOffMeasurement+snpMeasurementLen]),
		ReportedTCB: binary.LittleEndian.Uint64(report[snpOffReportedTCB:]),
		ChipID:      bytes.Clone(report[snpOffChipID : snpOffChipID+snpChipIDLen]),
		Leaf:        leaf,
		chain:       paths[0],
		paths:       paths,
	}
	copy(res.ReportData[:], report[snpOffReportData:])
	if v.coll != nil {
		if res.chain, err = v.unrevokedPath(collateral.VendorAMD, paths); err != nil {
			return nil, err
		}
		res.CollateralChecked = true
	}
	return res, nil
}

// withCachedAMDCertificates returns chain followed by the tenant's cached
// AMD certificates, so a caller may send only the VCEK or VLEK. The cached
// certificates are only intermediates: the store's roots alone anchor.
func (v *Verifier) withCachedAMDCertificates(chain [][]byte) [][]byte {
	if v.coll == nil || len(chain) == 0 {
		return chain
	}
	out := append([][]byte(nil), chain...)
	for _, c := range v.coll.Certificates() {
		out = append(out, c.Raw)
	}
	return out
}

// verifySNPSignature checks the ECDSA P-384 SHA-384 signature at 0x2A0 over
// bytes 0x000-0x29F under the leaf's key. R and S are 72 bytes
// little-endian each; bytes above the 48 of a P-384 scalar must be zero.
func verifySNPSignature(leaf *x509.Certificate, report []byte) error {
	pub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P384() {
		return fmt.Errorf("%w: the leaf key is not ECDSA P-384", ErrEvidenceSignature)
	}
	rLE := report[snpOffSignature : snpOffSignature+snpSigComponent]
	sLE := report[snpOffSignature+snpSigComponent : snpOffSignature+2*snpSigComponent]
	var zero [snpSigComponent - p384ScalarLen]byte
	if !bytes.Equal(rLE[p384ScalarLen:], zero[:]) || !bytes.Equal(sLE[p384ScalarLen:], zero[:]) {
		return fmt.Errorf("%w: signature component above 48 bytes", ErrEvidenceSignature)
	}
	digest := sha512.Sum384(report[:snpOffSignature])
	if !ecdsa.Verify(pub, digest[:], leToInt(rLE[:p384ScalarLen]), leToInt(sLE[:p384ScalarLen])) {
		return ErrEvidenceSignature
	}
	return nil
}

func leToInt(le []byte) *big.Int {
	be := make([]byte, len(le))
	for i := range le {
		be[len(le)-1-i] = le[i]
	}
	return new(big.Int).SetBytes(be)
}

// checkSNPBinding checks that the leaf belongs to the report. A VCEK
// carries the chip's hwID, which must equal CHIP_ID (a masked, all-zero
// CHIP_ID never matches); a VLEK carries none. Both carry the SPLs, which
// must equal REPORTED_TCB's bootloader, TEE, SNP and microcode bytes in the
// Milan and Genoa layout; another CPU family's report is refused.
func checkSNPBinding(leaf *x509.Certificate, report []byte, signingKey uint32) error {
	if binary.LittleEndian.Uint32(report[snpOffVersion:]) >= 3 {
		if fam := report[snpOffCPUIDFamily]; fam != cpuFamilyMilanGenoa {
			return fmt.Errorf("%w: CPU family %#x has a TCB layout this verifier does not read", ErrBinding, fam)
		}
	}
	hwid, hasHWID := leafHWID(leaf)
	switch signingKey {
	case snpSigningKeyVCEK:
		if !hasHWID {
			return fmt.Errorf("%w: a VCEK-signed report with a leaf that carries no hwID", ErrBinding)
		}
		if !bytes.Equal(hwid, report[snpOffChipID:snpOffChipID+snpChipIDLen]) {
			return fmt.Errorf("%w: the VCEK is another chip's", ErrBinding)
		}
	case snpSigningKeyVLEK:
		if hasHWID {
			return fmt.Errorf("%w: a VLEK-signed report with a VCEK leaf", ErrBinding)
		}
	}
	tcb := report[snpOffReportedTCB : snpOffReportedTCB+8]
	for _, spl := range []struct {
		name string
		oid  asn1.ObjectIdentifier
		got  byte
	}{
		{"bootloader", oidBlSPL, tcb[0]},
		{"TEE", oidTeeSPL, tcb[1]},
		{"SNP", oidSnpSPL, tcb[6]},
		{"microcode", oidUcodeSPL, tcb[7]},
	} {
		want, err := leafSPL(leaf, spl.oid)
		if err != nil {
			return fmt.Errorf("%w: %s SPL: %w", ErrBinding, spl.name, err)
		}
		if want != int(spl.got) {
			return fmt.Errorf("%w: %s SPL %d in the report, %d in the leaf", ErrBinding, spl.name, spl.got, want)
		}
	}
	return nil
}

// leafHWID returns the leaf's hwID extension. AMD's KDS writes its value as
// the 64 raw bytes; a DER OCTET STRING of 64 bytes is read too.
func leafHWID(leaf *x509.Certificate) ([]byte, bool) {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oidHWID) {
			continue
		}
		if len(ext.Value) == snpChipIDLen {
			return ext.Value, true
		}
		var octets []byte
		if rest, err := asn1.Unmarshal(ext.Value, &octets); err == nil && len(rest) == 0 && len(octets) == snpChipIDLen {
			return octets, true
		}
		return ext.Value, true // present but malformed: never equals a CHIP_ID
	}
	return nil, false
}

// leafSPL returns the DER INTEGER value of the leaf's SPL extension oid.
func leafSPL(leaf *x509.Certificate, oid asn1.ObjectIdentifier) (int, error) {
	for _, ext := range leaf.Extensions {
		if !ext.Id.Equal(oid) {
			continue
		}
		var v int
		rest, err := asn1.Unmarshal(ext.Value, &v)
		if err != nil {
			return 0, err
		}
		if len(rest) != 0 || v < 0 || v > 0xFF {
			return 0, fmt.Errorf("SPL value out of range")
		}
		return v, nil
	}
	return 0, fmt.Errorf("extension %s absent", oid)
}
