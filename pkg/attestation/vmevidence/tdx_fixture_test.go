package vmevidence_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-enclave"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral/collateraltest"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
)

// TDX quote version 4 layout (Intel TDX DCAP Quoting Library API, "Quote
// Format"), written out here independently of the code under test.
// Integers are little-endian; signatures are r||s, 32 bytes each,
// big-endian; the attestation key is the raw x||y point.
const (
	tdxHeaderSize = 48
	tdxBodySize   = 584
	tdxOffBody    = tdxHeaderSize
	tdxOffMRTD    = tdxOffBody + 136
	tdxMRTDLen    = 48

	// Offsets into the TD report body.
	tdxBodyModuleMajor    = 1 // TEE_TCB_SVN[1]
	tdxBodyMRSignerSEAM   = 64
	tdxBodySEAMAttributes = 112
	tdxBodyTDAttributes   = 120

	tdxOffReportData   = tdxOffBody + 520
	tdxOffSigDataLen   = tdxOffBody + tdxBodySize // 632, also the end of the signed bytes
	tdxOffSigData      = tdxOffSigDataLen + 4     // 636
	tdxOffQuoteSig     = tdxOffSigData            // 64 bytes
	tdxOffAttKey       = tdxOffQuoteSig + 64      // 64 bytes
	tdxOffCertType     = tdxOffAttKey + 64        // u16
	tdxOffCertSize     = tdxOffCertType + 2       // u32
	tdxOffQEReport     = tdxOffCertSize + 4       // 384 bytes
	tdxQEReportSize    = 384
	tdxOffQEReportSig  = tdxOffQEReport + tdxQEReportSize // 64 bytes
	tdxQEOffReportData = 320

	tdxVersion          = 4
	tdxKeyTypeECDSAP256 = 2
	tdxTEETypeTDX       = 0x81
	tdxCertQEReport     = 6
	tdxCertPCKChain     = 5
)

// intelQEVendorID is the QE vendor ID of Intel's Quoting Enclave.
var intelQEVendorID = []byte{
	0x93, 0x9a, 0x72, 0x33, 0xf7, 0x9c, 0x4c, 0xa9,
	0x94, 0x0a, 0x0d, 0xb3, 0x95, 0x7f, 0x06, 0x07,
}

// tdxFixture is an Intel-shaped PCK hierarchy (root, platform CA, PCK leaf,
// all ECDSA P-256) and a Quoting Enclave attestation key, made per test.
type tdxFixture struct {
	root, platformCA, pck *x509.Certificate
	pckKey, attKey        *ecdsa.PrivateKey
	rootKey, caKey        *ecdsa.PrivateKey
}

// tdxPCKTCB is the TCB the fixture's PCK certificate names.
var tdxPCKTCB = collateraltest.PCKTCB{FMSPC: [6]byte{0x00, 0x90, 0x6e, 0xd5}, SGX: [16]byte{3, 3, 2, 2}, PCESVN: 11}

func newTDXFixture(t *testing.T) *tdxFixture {
	t.Helper()
	return newTDXFixtureUnder(t, pkix.Name{CommonName: "Intel SGX Root CA", Organization: []string{"Intel Corporation"}})
}

// newTDXFixtureUnder is newTDXFixture with a root of the given subject.
func newTDXFixtureUnder(t *testing.T, rootName pkix.Name) *tdxFixture {
	t.Helper()
	gen := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatalf("generate P-256 key: %v", err)
		}
		return k
	}
	rootKey, caKey, pckKey := gen(), gen(), gen()
	now := time.Now()
	intel := func(serial int64, cn string, ca bool) *x509.Certificate {
		c := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn, Organization: []string{"Intel Corporation"}},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(24 * time.Hour),
		}
		if ca {
			c.KeyUsage = x509.KeyUsageCertSign | x509.KeyUsageCRLSign
			c.BasicConstraintsValid = true
			c.IsCA = true
		} else {
			c.KeyUsage = x509.KeyUsageDigitalSignature | x509.KeyUsageContentCommitment
		}
		return c
	}
	rootTmpl := intel(1, "Intel SGX Root CA", true)
	rootTmpl.Subject = rootName
	root := mustCert(t, rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	platformCA := mustCert(t, intel(2, "Intel SGX PCK Platform CA", true), root, &caKey.PublicKey, rootKey)
	pckTmpl := intel(3, "Intel SGX PCK Certificate", false)
	pckTmpl.ExtraExtensions = []pkix.Extension{collateraltest.PCKExtension(t, tdxPCKTCB)}
	pck := mustCert(t, pckTmpl, platformCA, &pckKey.PublicKey, caKey)
	return &tdxFixture{root: root, platformCA: platformCA, pck: pck, pckKey: pckKey, attKey: gen(), rootKey: rootKey, caKey: caKey}
}

// pckChain is the type 5 certification data as a quote carries it: PEM,
// leaf, platform CA, root.
func (f *tdxFixture) pckChain() []byte {
	var out []byte
	for _, c := range []*x509.Certificate{f.pck, f.platformCA, f.root} {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// chainDER is the same chain as DER, leaf first, as a caller passes it.
func (f *tdxFixture) chainDER() [][]byte {
	return [][]byte{f.pck.Raw, f.platformCA.Raw, f.root.Raw}
}

// quoteParts are the fields of a quote that a test varies.
type quoteParts struct {
	version   uint16
	keyType   uint16
	teeType   uint32
	nonce     []byte
	certType  uint16
	innerType uint16
	pckChain  []byte
	authData  []byte
	// qeReportData, when set, replaces the QE REPORT_DATA that binds the
	// attestation key; the QE report is still signed by the PCK key.
	qeReportData *[64]byte
	// qeReportEdit, when set, changes the QE report after its identity
	// fields are written and before the PCK key signs it.
	qeReportEdit func(report []byte)
	// bodyEdit, when set, changes the TD report body before the attestation
	// key signs it.
	bodyEdit func(body []byte)
}

// Offsets of the QE report's identity fields (an SGX REPORT body) and the
// identity of Intel's TD Quoting Enclave.
const (
	tdxQEOffMiscSelect = 16
	tdxQEOffAttributes = 48
	tdxQEOffMRSigner   = 128
	tdxQEOffISVProdID  = 256
	tdxQEISVProdID     = 2
	tdxQEFlags         = 0x11 // INIT | PROVISIONKEY
)

// intelTDQEMRSigner is Intel's TD QE MRSIGNER (Intel PCS, "TD_QE").
var intelTDQEMRSigner = []byte{
	0xdc, 0x9e, 0x2a, 0x7c, 0x6f, 0x94, 0x8f, 0x17, 0x47, 0x4e, 0x34, 0xa7, 0xfc, 0x43, 0xed, 0x03,
	0x0f, 0x7c, 0x15, 0x63, 0xf1, 0xba, 0xbd, 0xdf, 0x63, 0x40, 0xc8, 0x2e, 0x0e, 0x54, 0xa8, 0xc5,
}

func attKeyRaw(k *ecdsa.PrivateKey) []byte {
	b, err := k.PublicKey.Bytes() // 0x04 || x || y
	if err != nil {
		panic(err)
	}
	return b[1:]
}

func signP256(t *testing.T, key *ecdsa.PrivateKey, msg []byte) []byte {
	t.Helper()
	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return sig
}

func u16(v uint16) []byte { return binary.LittleEndian.AppendUint16(nil, v) }
func u32(v uint32) []byte { return binary.LittleEndian.AppendUint32(nil, v) }

// tdxMRTD is the MRTD every fixture quote carries.
func tdxMRTD() []byte {
	m := make([]byte, tdxMRTDLen)
	for i := range m {
		m[i] = 0xA0 + byte(i)
	}
	return m
}

// quote builds a version 4 TDX quote over nonce, signed by the attestation
// key, with a QE report bound to that key and signed by the PCK key. Each
// mod changes a part before the quote is built and signed.
func (f *tdxFixture) quote(t *testing.T, nonce []byte, mods ...func(*quoteParts)) []byte {
	t.Helper()
	p := quoteParts{
		version:   tdxVersion,
		keyType:   tdxKeyTypeECDSAP256,
		teeType:   tdxTEETypeTDX,
		nonce:     nonce,
		certType:  tdxCertQEReport,
		innerType: tdxCertPCKChain,
		pckChain:  f.pckChain(),
		authData:  []byte("qe-authentication-data-0123456789"),
	}
	for _, m := range mods {
		m(&p)
	}

	header := make([]byte, tdxHeaderSize)
	binary.LittleEndian.PutUint16(header[0:], p.version)
	binary.LittleEndian.PutUint16(header[2:], p.keyType)
	binary.LittleEndian.PutUint32(header[4:], p.teeType)
	copy(header[12:], intelQEVendorID)
	for i := 28; i < tdxHeaderSize; i++ {
		header[i] = byte(i) // user data
	}

	body := make([]byte, tdxBodySize)
	for i := range body {
		body[i] = byte(i * 7) // TEE_TCB_SVN, MRSEAM, ..., RTMRs: any value
	}
	// The TDX module Intel's collateral names: its major version 1, of a
	// zero MRSIGNERSEAM and zero SEAMATTRIBUTES.
	body[tdxBodyModuleMajor] = 1
	clear(body[tdxBodyMRSignerSEAM:tdxBodyTDAttributes])
	copy(body[tdxOffMRTD-tdxOffBody:], tdxMRTD())
	rd := body[tdxOffReportData-tdxOffBody:]
	clear(rd)
	copy(rd, p.nonce)
	if p.bodyEdit != nil {
		p.bodyEdit(body)
	}

	signed := append(append([]byte{}, header...), body...)
	attPub := attKeyRaw(f.attKey)

	qeReport := make([]byte, tdxQEReportSize)
	for i := range qeReport {
		qeReport[i] = byte(i * 3) // CPUSVN, MRENCLAVE, ...: any value
	}
	// Intel's TD QE: MISCSELECT 0, FLAGS INIT|PROVISIONKEY|MODE64BIT (the
	// mask ignores MODE64BIT), any XFRM, its MRSIGNER and ISVPRODID.
	binary.LittleEndian.PutUint32(qeReport[tdxQEOffMiscSelect:], 0)
	binary.LittleEndian.PutUint64(qeReport[tdxQEOffAttributes:], tdxQEFlags|0x04)
	copy(qeReport[tdxQEOffMRSigner:], intelTDQEMRSigner)
	binary.LittleEndian.PutUint16(qeReport[tdxQEOffISVProdID:], tdxQEISVProdID)
	qeRD := qeReport[tdxQEOffReportData:]
	clear(qeRD)
	if p.qeReportData != nil {
		copy(qeRD, p.qeReportData[:])
	} else {
		h := sha256.Sum256(append(append([]byte{}, attPub...), p.authData...))
		copy(qeRD, h[:])
	}
	if p.qeReportEdit != nil {
		p.qeReportEdit(qeReport)
	}

	var certData []byte
	certData = append(certData, qeReport...)
	certData = append(certData, signP256(t, f.pckKey, qeReport)...)
	certData = append(certData, u16(uint16(len(p.authData)))...)
	certData = append(certData, p.authData...)
	certData = append(certData, u16(p.innerType)...)
	certData = append(certData, u32(uint32(len(p.pckChain)))...)
	certData = append(certData, p.pckChain...)

	var sigData []byte
	sigData = append(sigData, signP256(t, f.attKey, signed)...)
	sigData = append(sigData, attPub...)
	sigData = append(sigData, u16(p.certType)...)
	sigData = append(sigData, u32(uint32(len(certData)))...)
	sigData = append(sigData, certData...)

	q := append(signed, u32(uint32(len(sigData)))...)
	return append(q, sigData...)
}

func tdxEvidence(q []byte) enclave.Evidence {
	return enclave.Evidence{Format: confidentialvm.FormatTDXQuote, Data: q}
}
