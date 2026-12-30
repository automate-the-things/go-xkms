package vmevidence_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// Test vectors are generated at test time: an RSASSA-PSS ARK and ASK (RSA
// 2048 here, to keep the suite fast; AMD's are RSA 4096 and the verifier
// does not depend on the size), an ECDSA P-384 VCEK or VLEK carrying AMD's
// SPL and hwID extensions, and an SNP ATTESTATION_REPORT built and signed
// in the test. Offsets are the SEV-SNP firmware ABI's, written out here so
// that the tests pin the layout independently of the code.
const (
	reportSize       = 0x4A0
	offVersion       = 0x00
	offGuestSVN      = 0x04
	offSigAlgo       = 0x34
	offFlags         = 0x48
	offReportData    = 0x50
	offMeasurement   = 0x90
	offReportedTCB   = 0x180
	offCPUIDFamily   = 0x188
	offChipID        = 0x1A0
	offSignature     = 0x2A0
	signedEnd        = 0x2A0
	sigComponentSize = 72
	p384Size         = 48

	signingKeyVCEK = 0
	signingKeyVLEK = 1
	signingKeyNone = 7
)

var (
	oidBlSPL    = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 1}
	oidTeeSPL   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 2}
	oidSnpSPL   = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 3}
	oidUcodeSPL = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 3, 8}
	oidHWID     = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 3704, 1, 4}
)

// The test TCB: bootloader 3, TEE 0, SNP 20, microcode 209 (Milan and
// Genoa layout: bytes 0, 1, 6 and 7 of the little-endian TCB_VERSION).
const (
	tcbBoot  = 3
	tcbTee   = 0
	tcbSnp   = 20
	tcbUcode = 209
)

func testTCB() uint64 {
	return uint64(tcbBoot) | uint64(tcbTee)<<8 | uint64(tcbSnp)<<48 | uint64(tcbUcode)<<56
}

var (
	amdKeysOnce sync.Once
	arkKey      *rsa.PrivateKey
	askKey      *rsa.PrivateKey
	amdKeysErr  error
)

func amdKeys(t *testing.T) (*rsa.PrivateKey, *rsa.PrivateKey) {
	t.Helper()
	amdKeysOnce.Do(func() {
		arkKey, amdKeysErr = rsa.GenerateKey(rand.Reader, 2048)
		if amdKeysErr == nil {
			askKey, amdKeysErr = rsa.GenerateKey(rand.Reader, 2048)
		}
	})
	if amdKeysErr != nil {
		t.Fatalf("generate AMD keys: %v", amdKeysErr)
	}
	return arkKey, askKey
}

// leafSpec describes the VCEK or VLEK certificate a fixture issues.
type leafSpec struct {
	vlek   bool // no hwID extension
	chipID [64]byte
	boot   int
	tee    int
	snp    int
	ucode  int
	curve  elliptic.Curve
	// rootName, when set, names the ARK instead of AMD's "ARK-Milan".
	rootName *pkix.Name
	// issuerName, when set, is the CN of the leaf's issuer instead of AMD's
	// for the leaf's kind and the ARK's product.
	issuerName string
}

func defaultLeaf() leafSpec {
	var chip [64]byte
	for i := range chip {
		chip[i] = byte(0xC0 + i)
	}
	return leafSpec{chipID: chip, boot: tcbBoot, tee: tcbTee, snp: tcbSnp, ucode: tcbUcode, curve: elliptic.P384()}
}

type snpFixture struct {
	ark, ask, leaf *x509.Certificate
	leafKey        *ecdsa.PrivateKey
	chipID         [64]byte
}

// chain is the DER chain a caller passes: leaf first, root excluded.
func (f *snpFixture) chain() [][]byte {
	return [][]byte{f.leaf.Raw, f.ask.Raw}
}

func newSNPFixture(t *testing.T, spec leafSpec) *snpFixture {
	t.Helper()
	ark, ask := amdKeys(t)
	now := time.Now()
	arkTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "ARK-Milan", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	if spec.rootName != nil {
		arkTmpl.Subject = *spec.rootName
	}
	arkCert := mustCert(t, arkTmpl, arkTmpl, &ark.PublicKey, ark)
	// AMD's ASK issues VCEKs, its ASVK VLEKs.
	product := strings.TrimPrefix(arkTmpl.Subject.CommonName, "ARK-")
	askName := "SEV-" + product
	if spec.vlek {
		askName = "SEV-VLEK-" + product
	}
	if spec.issuerName != "" {
		askName = spec.issuerName
	}
	askTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: askName, Organization: []string{"Advanced Micro Devices"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}
	askCert := mustCert(t, askTmpl, arkCert, &ask.PublicKey, ark)

	leafKey, err := ecdsa.GenerateKey(spec.curve, rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	exts := []pkix.Extension{
		splExt(t, oidBlSPL, spec.boot),
		splExt(t, oidTeeSPL, spec.tee),
		splExt(t, oidSnpSPL, spec.snp),
		splExt(t, oidUcodeSPL, spec.ucode),
	}
	cn := "SEV-VCEK"
	if spec.vlek {
		cn = "SEV-VLEK"
	} else {
		// AMD's KDS writes the hwID extension value as the 64 raw bytes.
		exts = append(exts, pkix.Extension{Id: oidHWID, Value: append([]byte(nil), spec.chipID[:]...)})
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:       big.NewInt(3),
		Subject:            pkix.Name{CommonName: cn, Organization: []string{"Advanced Micro Devices"}},
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(24 * time.Hour),
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions:    exts,
	}
	leafCert := mustCert(t, leafTmpl, askCert, &leafKey.PublicKey, ask)
	return &snpFixture{ark: arkCert, ask: askCert, leaf: leafCert, leafKey: leafKey, chipID: spec.chipID}
}

func splExt(t *testing.T, oid asn1.ObjectIdentifier, v int) pkix.Extension {
	t.Helper()
	der, err := asn1.Marshal(v)
	if err != nil {
		t.Fatalf("marshal SPL: %v", err)
	}
	return pkix.Extension{Id: oid, Value: der}
}

func mustCert(t *testing.T, tmpl, parent *x509.Certificate, pub any, priv any) *x509.Certificate {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, priv)
	if err != nil {
		t.Fatalf("create certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate %q: %v", tmpl.Subject.CommonName, err)
	}
	return cert
}

// measurement is the test guest's launch measurement.
func measurement() []byte {
	m := make([]byte, p384Size)
	for i := range m {
		m[i] = byte(0x40 + i)
	}
	return m
}

// unsignedReport builds a version 3 report of a Milan guest over the nonce,
// signed by the given signing key kind, before its signature is written.
func (f *snpFixture) unsignedReport(nonce []byte, signingKey uint32) []byte {
	r := make([]byte, reportSize)
	binary.LittleEndian.PutUint32(r[offVersion:], 3)
	binary.LittleEndian.PutUint32(r[offGuestSVN:], 1)
	binary.LittleEndian.PutUint32(r[offSigAlgo:], 1)
	binary.LittleEndian.PutUint32(r[offFlags:], signingKey<<2)
	copy(r[offReportData:offReportData+64], nonce)
	copy(r[offMeasurement:], measurement())
	binary.LittleEndian.PutUint64(r[offReportedTCB:], testTCB())
	r[offCPUIDFamily] = 0x19
	copy(r[offChipID:offChipID+64], f.chipID[:])
	return r
}

// sign writes the ECDSA P-384 signature of bytes 0x000-0x29F at 0x2A0: R
// and S, each 72 bytes little-endian, of which the low 48 carry the value.
func (f *snpFixture) sign(t *testing.T, r []byte) []byte {
	t.Helper()
	digest := sha512.Sum384(r[:signedEnd])
	sr, ss, err := ecdsa.Sign(rand.Reader, f.leafKey, digest[:])
	if err != nil {
		t.Fatalf("sign report: %v", err)
	}
	clear(r[offSignature : offSignature+2*sigComponentSize])
	putLE(r[offSignature:offSignature+sigComponentSize], sr)
	putLE(r[offSignature+sigComponentSize:offSignature+2*sigComponentSize], ss)
	return r
}

func putLE(dst []byte, v *big.Int) {
	be := v.FillBytes(make([]byte, p384Size))
	for i := range be {
		dst[i] = be[len(be)-1-i]
	}
}

// report is a signed VCEK report over the nonce.
func (f *snpFixture) report(t *testing.T, nonce []byte) []byte {
	t.Helper()
	return f.sign(t, f.unsignedReport(nonce, signingKeyVCEK))
}

// fakeRoots is a truststore.PurposeLister over a map, counting reads.
type fakeRoots struct {
	mu    sync.Mutex
	roots map[truststore.CertPurpose][]*x509.Certificate
	err   error
	reads int
}

func newRoots(purpose truststore.CertPurpose, certs ...*x509.Certificate) *fakeRoots {
	return &fakeRoots{roots: map[truststore.CertPurpose][]*x509.Certificate{purpose: certs}}
}

func (f *fakeRoots) CertificatesByPurpose(p truststore.CertPurpose) ([]*x509.Certificate, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.err != nil {
		return nil, f.err
	}
	return append([]*x509.Certificate(nil), f.roots[p]...), nil
}

func (f *fakeRoots) set(p truststore.CertPurpose, certs ...*x509.Certificate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.roots = map[truststore.CertPurpose][]*x509.Certificate{p: certs}
}

var errStoreDown = errors.New("store down")

// otherRoot is a vm-vendor root that signed none of a fixture's chain.
func otherRoot(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate root key: %v", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9),
		Subject:               pkix.Name{CommonName: "ARK-Genoa", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	return mustCert(t, tmpl, tmpl, &key.PublicKey, key)
}
