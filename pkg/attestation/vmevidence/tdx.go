package vmevidence

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/big"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// TDX quote version 4 layout (Intel TDX DCAP Quoting Library API, "Quote
// Format"). Integers are little-endian; ECDSA signatures are r||s, 32
// bytes each, big-endian; the attestation key is the raw x||y point.
const (
	tdxHeaderSize    = 48
	tdxBodySize      = 584
	tdxOffBody       = tdxHeaderSize
	tdxOffSigDataLen = tdxOffBody + tdxBodySize // also the end of the signed bytes
	tdxOffSigData    = tdxOffSigDataLen + 4

	tdxBodyOffTEETCBSVN = 0
	tdxTEETCBSVNLen     = 16
	// MRSIGNERSEAM and SEAMATTRIBUTES: who signed the TDX module that made
	// the report, and the module's attributes.
	tdxBodyOffMRSignerSEAM   = 64
	tdxBodyOffSEAMAttributes = 112
	tdxBodyOffMRTD           = 136
	tdxMRTDLen               = 48
	tdxBodyOffReportData     = 520

	tdxVersion          = 4
	tdxKeyTypeECDSAP256 = 2
	tdxTEETypeTDX       = 0x81

	p256SigLen = 64 // r||s
	p256KeyLen = 64 // x||y

	// Certification data: a u16 type and a u32 size, then the data.
	certDataHeaderLen   = 6
	tdxCertQEReport     = 6 // QE report certification data
	tdxCertPCKChain     = 5 // PCK certificate chain, PEM
	qeReportSize        = 384
	qeReportOffRepData  = 320
	qeAuthDataLenSize   = 2
	tdxFixedSigDataSize = p256SigLen + p256KeyLen + certDataHeaderLen

	// The QE report is an SGX REPORT body; these are the offsets of the
	// identity fields checkQEIdentity reads.
	qeReportOffMiscSelect = 16  // u32
	qeReportOffAttributes = 48  // FLAGS u64, then XFRM u64
	qeReportOffMRSigner   = 128 // 32 bytes
	qeReportOffISVProdID  = 256 // u16
	qeReportOffISVSVN     = 258 // u16

	// Intel's TD Quoting Enclave identity (Intel PCS, enclave identity
	// "TD_QE"): its ISVPRODID, its MISCSELECT, and its ATTRIBUTES FLAGS
	// under their mask. The mask ignores only MODE64BIT; the expected
	// value is INIT and PROVISIONKEY set and DEBUG clear.
	intelTDQEISVProdID    = 2
	intelTDQEMiscSelect   = 0
	intelTDQEFlagsMask    = 0xFFFFFFFFFFFFFFFB
	intelTDQEFlags        = 0x11
	sgxAttributeDebugFlag = 0x02
)

// intelTDQEMRSigner is the MRSIGNER of Intel's TD Quoting Enclave: the
// SHA-256 of the key Intel signs the QE with (Intel PCS, enclave identity
// "TD_QE"). A PCK key signs the report of any enclave with the PROVISIONKEY
// attribute, which a platform owner can launch, so only a report from this
// signer's QE binds an attestation key Intel's QE holds.
var intelTDQEMRSigner = [32]byte{
	0xdc, 0x9e, 0x2a, 0x7c, 0x6f, 0x94, 0x8f, 0x17, 0x47, 0x4e, 0x34, 0xa7, 0xfc, 0x43, 0xed, 0x03,
	0x0f, 0x7c, 0x15, 0x63, 0xf1, 0xba, 0xbd, 0xdf, 0x63, 0x40, 0xc8, 0x2e, 0x0e, 0x54, 0xa8, 0xc5,
}

// tdxQuote holds the parts of a version 4 TDX quote that the verifier
// checks. Every slice aliases the quote.
type tdxQuote struct {
	signed      []byte // header and TD report body
	body        []byte
	quoteSig    []byte
	attKey      []byte
	qeReport    []byte
	qeReportSig []byte
	authData    []byte
	pckChain    [][]byte // DER, leaf first, as the quote carries it
}

// verifyTDX runs the V2 checks of docs/plans/2380.md in order: the quote's
// form, the PCK chain, the QE report signature, the QE's identity, the quote
// signature, the QE report's binding of the attestation key, and the nonce.
func (v *Verifier) verifyTDX(quote []byte, chain [][]byte, nonce []byte) (*Result, error) {
	q, err := parseTDXQuote(quote)
	if err != nil {
		return nil, err
	}
	if len(chain) != 0 && !equalChains(chain, q.pckChain) {
		return nil, fmt.Errorf("%w: the caller's chain is not the quote's PCK chain", ErrChain)
	}
	paths, err := v.verifyChain(q.pckChain, confidentialvm.FormatTDXQuote)
	if err != nil {
		return nil, err
	}
	leaf := paths[0][0] // every path starts at the leaf
	pck, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pck.Curve != elliptic.P256() {
		return nil, fmt.Errorf("%w: the PCK key is not ECDSA P-256", ErrEvidenceSignature)
	}
	if !verifyP256(pck, q.qeReport, q.qeReportSig) {
		return nil, fmt.Errorf("%w: the QE report signature", ErrEvidenceSignature)
	}
	if err := checkQEIdentity(q.qeReport); err != nil {
		return nil, err
	}
	attKey, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append([]byte{0x04}, q.attKey...))
	if err != nil {
		return nil, fmt.Errorf("%w: the attestation key: %w", ErrEvidenceSignature, err)
	}
	if !verifyP256(attKey, q.signed, q.quoteSig) {
		return nil, fmt.Errorf("%w: the quote signature", ErrEvidenceSignature)
	}
	if err := checkTDXBinding(q); err != nil {
		return nil, err
	}
	if err := checkNonce(q.body[tdxBodyOffReportData:tdxBodyOffReportData+reportDataSize], nonce); err != nil {
		return nil, err
	}

	res := &Result{
		Format:      confidentialvm.FormatTDXQuote,
		Measurement: bytes.Clone(q.body[tdxBodyOffMRTD : tdxBodyOffMRTD+tdxMRTDLen]),
		Leaf:        leaf,
		chain:       paths[0],
	}
	copy(res.ReportData[:], q.body[tdxBodyOffReportData:])
	if v.coll != nil {
		if res.chain, err = v.unrevokedPath(collateral.VendorIntel, paths); err != nil {
			return nil, err
		}
		if res.TCBStatus, res.qeStatus, err = v.checkTDXCollateral(q, res.chain); err != nil {
			return nil, err
		}
		res.CollateralChecked = true
	}
	return res, nil
}

// checkTDXCollateral checks the quote against the tenant's collateral: the
// platform's TCB and its TDX module against the TCB info for its FMSPC, and
// the QE report against the TD QE identity. path is the PCK path that passed
// Intel's lists. It returns the status of the platform with its module, and
// that of the Quoting Enclave.
func (v *Verifier) checkTDXCollateral(q *tdxQuote, path []*x509.Certificate) (platform, qeStatus string, err error) {
	now := v.now()
	root := path[len(path)-1]
	var td collateral.TDReport
	copy(td.TEETCBSVN[:], q.body[tdxBodyOffTEETCBSVN:])
	copy(td.MRSignerSEAM[:], q.body[tdxBodyOffMRSignerSEAM:])
	copy(td.SEAMAttributes[:], q.body[tdxBodyOffSEAMAttributes:])
	if platform, err = v.coll.CheckTDXPlatform(path[0], td, root, now); err != nil {
		return "", "", err
	}
	qe := collateral.QEReport{
		MiscSelect: binary.LittleEndian.Uint32(q.qeReport[qeReportOffMiscSelect:]),
		ISVProdID:  binary.LittleEndian.Uint16(q.qeReport[qeReportOffISVProdID:]),
		ISVSVN:     binary.LittleEndian.Uint16(q.qeReport[qeReportOffISVSVN:]),
	}
	copy(qe.Attributes[:], q.qeReport[qeReportOffAttributes:])
	copy(qe.MRSigner[:], q.qeReport[qeReportOffMRSigner:])
	if qeStatus, err = v.coll.CheckTDQE(qe, root, now); err != nil {
		return "", "", err
	}
	return platform, qeStatus, nil
}

// parseTDXQuote splits a version 4 TDX quote whose certification data is a
// QE report (type 6) nesting the PCK chain (type 5). Every length must
// account for the bytes exactly; anything else is ErrMalformedEvidence.
func parseTDXQuote(b []byte) (*tdxQuote, error) {
	malformed := func(format string, args ...any) error {
		return fmt.Errorf("%w: TDX quote: %s", ErrMalformedEvidence, fmt.Sprintf(format, args...))
	}
	if len(b) < tdxOffSigData {
		return nil, malformed("%d bytes, shorter than its header and TD report", len(b))
	}
	if ver := binary.LittleEndian.Uint16(b[0:]); ver != tdxVersion {
		return nil, malformed("version %d", ver)
	}
	if kt := binary.LittleEndian.Uint16(b[2:]); kt != tdxKeyTypeECDSAP256 {
		return nil, malformed("attestation key type %d", kt)
	}
	if tee := binary.LittleEndian.Uint32(b[4:]); tee != tdxTEETypeTDX {
		return nil, malformed("TEE type %#x", tee)
	}
	q := &tdxQuote{signed: b[:tdxOffSigDataLen], body: b[tdxOffBody:tdxOffSigDataLen]}

	sig := b[tdxOffSigData:]
	if n := binary.LittleEndian.Uint32(b[tdxOffSigDataLen:]); uint64(n) != uint64(len(sig)) {
		return nil, malformed("signature data of %d bytes, %d follow", n, len(sig))
	}
	if len(sig) < tdxFixedSigDataSize {
		return nil, malformed("signature data of %d bytes", len(sig))
	}
	q.quoteSig = sig[:p256SigLen]
	q.attKey = sig[p256SigLen : p256SigLen+p256KeyLen]
	certType, certData, err := readCertData(sig[p256SigLen+p256KeyLen:])
	if err != nil {
		return nil, malformed("certification data: %v", err)
	}
	if certType != tdxCertQEReport {
		return nil, malformed("certification data type %d, want %d", certType, tdxCertQEReport)
	}

	if len(certData) < qeReportSize+p256SigLen+qeAuthDataLenSize {
		return nil, malformed("QE report certification data of %d bytes", len(certData))
	}
	q.qeReport = certData[:qeReportSize]
	q.qeReportSig = certData[qeReportSize : qeReportSize+p256SigLen]
	rest := certData[qeReportSize+p256SigLen:]
	authLen := int(binary.LittleEndian.Uint16(rest))
	rest = rest[qeAuthDataLenSize:]
	if len(rest) < authLen {
		return nil, malformed("QE authentication data of %d bytes, %d follow", authLen, len(rest))
	}
	q.authData = rest[:authLen]
	innerType, chainPEM, err := readCertData(rest[authLen:])
	if err != nil {
		return nil, malformed("QE certification data: %v", err)
	}
	if innerType != tdxCertPCKChain {
		return nil, malformed("QE certification data type %d, want %d", innerType, tdxCertPCKChain)
	}
	if q.pckChain, err = pemCertificates(chainPEM); err != nil {
		return nil, malformed("PCK chain: %v", err)
	}
	return q, nil
}

// readCertData reads one certification data entry that fills b exactly.
func readCertData(b []byte) (uint16, []byte, error) {
	if len(b) < certDataHeaderLen {
		return 0, nil, fmt.Errorf("%d bytes", len(b))
	}
	typ := binary.LittleEndian.Uint16(b)
	size := binary.LittleEndian.Uint32(b[2:])
	data := b[certDataHeaderLen:]
	if uint64(size) != uint64(len(data)) {
		return 0, nil, fmt.Errorf("size %d, %d bytes follow", size, len(data))
	}
	return typ, data, nil
}

// pemPadding is what may surround and separate the PCK chain's blocks.
const pemPadding = " \t\r\n\x00"

// pemCertificates returns the DER of each CERTIFICATE block. Any other
// block type, a block with headers, and any byte outside a block but
// whitespace and NUL padding (before, between or after the blocks) are
// refused.
func pemCertificates(b []byte) ([][]byte, error) {
	var ders [][]byte
	rest := b
	for {
		// pem.Decode skips any text before a block: refuse all but
		// whitespace, so every byte of the chain is a block or padding.
		trimmed := bytes.TrimLeft(rest, pemPadding)
		if len(trimmed) == 0 {
			break
		}
		if !bytes.HasPrefix(trimmed, []byte("-----BEGIN ")) {
			return nil, fmt.Errorf("%d bytes that are not a PEM block at offset %d", len(trimmed), len(b)-len(trimmed))
		}
		var block *pem.Block
		block, rest = pem.Decode(trimmed)
		if block == nil {
			return nil, fmt.Errorf("a PEM block that does not decode at offset %d", len(b)-len(trimmed))
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a %q block", block.Type)
		}
		if len(block.Headers) != 0 {
			return nil, fmt.Errorf("a CERTIFICATE block with headers")
		}
		ders = append(ders, block.Bytes)
	}
	if len(ders) == 0 {
		return nil, fmt.Errorf("no CERTIFICATE block")
	}
	return ders, nil
}

func equalChains(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !bytes.Equal(a[i], b[i]) {
			return false
		}
	}
	return true
}

// verifyP256 checks an r||s signature over SHA-256(msg).
func verifyP256(pub *ecdsa.PublicKey, msg, sig []byte) bool {
	digest := sha256.Sum256(msg)
	r := new(big.Int).SetBytes(sig[:p256SigLen/2])
	s := new(big.Int).SetBytes(sig[p256SigLen/2:])
	return ecdsa.Verify(pub, digest[:], r, s)
}

// checkTDXBinding checks that the QE report binds the attestation key: its
// REPORT_DATA is SHA-256(attestation key || QE authentication data), then
// 32 zero bytes. The QE report's signature under the PCK key is checked
// before this, so the binding carries the PCK chain to the quote.
func checkTDXBinding(q *tdxQuote) error {
	want := sha256.Sum256(append(bytes.Clone(q.attKey), q.authData...))
	rd := q.qeReport[qeReportOffRepData : qeReportOffRepData+reportDataSize]
	var zero [reportDataSize - sha256.Size]byte
	if !bytes.Equal(rd[:sha256.Size], want[:]) || !bytes.Equal(rd[sha256.Size:], zero[:]) {
		return fmt.Errorf("%w: the QE report does not bind the attestation key", ErrBinding)
	}
	return nil
}

// checkQEIdentity checks that the PCK-signed QE report is from Intel's TD
// Quoting Enclave, not a debug build of it: its MRSIGNER and ISVPRODID, its
// MISCSELECT, and its ATTRIBUTES FLAGS under Intel's mask. These constants
// need no collateral; the QE's ISVSVN against Intel's TCB levels is read
// from the tenant's collateral (checkTDXCollateral).
func checkQEIdentity(report []byte) error {
	if !bytes.Equal(report[qeReportOffMRSigner:qeReportOffMRSigner+len(intelTDQEMRSigner)], intelTDQEMRSigner[:]) {
		return fmt.Errorf("%w: MRSIGNER %x is not Intel's TD QE", ErrQEIdentity, report[qeReportOffMRSigner:qeReportOffMRSigner+len(intelTDQEMRSigner)])
	}
	if id := binary.LittleEndian.Uint16(report[qeReportOffISVProdID:]); id != intelTDQEISVProdID {
		return fmt.Errorf("%w: ISVPRODID %d, want %d", ErrQEIdentity, id, intelTDQEISVProdID)
	}
	if ms := binary.LittleEndian.Uint32(report[qeReportOffMiscSelect:]); ms != intelTDQEMiscSelect {
		return fmt.Errorf("%w: MISCSELECT %#x, want %#x", ErrQEIdentity, ms, intelTDQEMiscSelect)
	}
	flags := binary.LittleEndian.Uint64(report[qeReportOffAttributes:])
	if flags&sgxAttributeDebugFlag != 0 {
		return fmt.Errorf("%w: a debug QE (ATTRIBUTES FLAGS %#x)", ErrQEIdentity, flags)
	}
	if flags&intelTDQEFlagsMask != intelTDQEFlags {
		return fmt.Errorf("%w: ATTRIBUTES FLAGS %#x, want %#x under mask %#x", ErrQEIdentity, flags, intelTDQEFlags, uint64(intelTDQEFlagsMask))
	}
	return nil
}
