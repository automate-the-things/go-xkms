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
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

// The reports below are made at test time (Tenant 06:15Z 12-07): a vendor
// root, an intermediate and a GPU leaf on P-384, an SPDM 1.1
// GET_MEASUREMENTS exchange signed by the leaf, and the VM's SNP report or
// TD quote carrying the requester nonce in its report data.

type chain struct {
	roots   *x509.CertPool
	certs   [][]byte // leaf first
	leafKey *ecdsa.PrivateKey
}

func newCert(t *testing.T, name string, ca bool, key *ecdsa.PrivateKey, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, []byte) {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  ca,
		KeyUsage:              x509.KeyUsageDigitalSignature,
	}
	if ca {
		tmpl.KeyUsage |= x509.KeyUsageCertSign
	}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return cert, der
}

func newKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// newChain is a chain whose keys are all on P-384.
func newChain(t *testing.T) chain {
	t.Helper()
	return newChainWithLeaf(t, elliptic.P384())
}

// newChainWithLeaf is a chain whose leaf key is on leafCurve, under a P-384
// root and intermediate.
func newChainWithLeaf(t *testing.T, leafCurve elliptic.Curve) chain {
	t.Helper()
	rootKey, interKey, leafKey := newKey(t, elliptic.P384()), newKey(t, elliptic.P384()), newKey(t, leafCurve)
	root, _ := newCert(t, "GPU vendor root", true, rootKey, nil, nil)
	inter, interDER := newCert(t, "GPU vendor intermediate", true, interKey, root, rootKey)
	_, leafDER := newCert(t, "GPU device", false, leafKey, inter, interKey)
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return chain{roots: pool, certs: [][]byte{leafDER, interDER}, leafKey: leafKey}
}

type block struct {
	index     uint8
	valueType uint8
	value     []byte
}

func request(nonce [NonceSize]byte) []byte {
	req := []byte{0x11, 0xE0, 0x01, 0xFF}
	req = append(req, nonce[:]...)
	return append(req, 0x00)
}

// response is the MEASUREMENTS response to req, signed by key as sign does
// over req || response without signature.
func response(t *testing.T, key *ecdsa.PrivateKey, req []byte, blocks []block, opaque []byte) []byte {
	t.Helper()
	var record []byte
	for _, b := range blocks {
		record = append(record, b.index, 0x01)
		record = binary.LittleEndian.AppendUint16(record, uint16(3+len(b.value)))
		record = append(record, b.valueType)
		record = binary.LittleEndian.AppendUint16(record, uint16(len(b.value)))
		record = append(record, b.value...)
	}
	body := []byte{0x11, 0x60, 0x00, 0x00, byte(len(blocks))}
	body = append(body, byte(len(record)), byte(len(record)>>8), byte(len(record)>>16))
	body = append(body, record...)
	body = append(body, bytes.Repeat([]byte{0x5A}, NonceSize)...)
	body = binary.LittleEndian.AppendUint16(body, uint16(len(opaque)))
	body = append(body, opaque...)
	return append(body, sign(t, key, req, body)...)
}

// sign is the signature r || s by key over req || body, each half as wide as
// the key's curve, hashed with SHA-256 up to P-256, SHA-384 on P-384 and
// SHA-512 on P-521.
func sign(t *testing.T, key *ecdsa.PrivateKey, req, body []byte) []byte {
	t.Helper()
	transcript := append(append([]byte{}, req...), body...)
	var digest []byte
	switch bits := key.Curve.Params().BitSize; {
	case bits <= 256:
		d := sha256.Sum256(transcript)
		digest = d[:]
	case bits == 384:
		d := sha512.Sum384(transcript)
		digest = d[:]
	default:
		d := sha512.Sum512(transcript)
		digest = d[:]
	}
	r, s, err := ecdsa.Sign(rand.Reader, key, digest)
	if err != nil {
		t.Fatal(err)
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	sig := make([]byte, 2*size)
	r.FillBytes(sig[:size])
	s.FillBytes(sig[size:])
	return sig
}

func snpReport(reportData []byte) []byte {
	b := make([]byte, 0x4A0)
	binary.LittleEndian.PutUint32(b, 2)
	copy(b[0x50:0x90], reportData)
	return b
}

func tdxQuote(reportData []byte) []byte {
	b := make([]byte, 48+584+4)
	binary.LittleEndian.PutUint16(b, 4)
	binary.LittleEndian.PutUint16(b[2:], 2)
	binary.LittleEndian.PutUint32(b[4:], 0x81)
	copy(b[568:632], reportData)
	return b
}

func testBlocks() []block {
	return []block{
		{index: 1, valueType: 0x01, value: bytes.Repeat([]byte{0x11}, 48)},
		{index: 2, valueType: 0x01, value: bytes.Repeat([]byte{0x22}, 48)},
	}
}

func testNonce() [NonceSize]byte {
	var n [NonceSize]byte
	for i := range n {
		n[i] = byte(i + 1)
	}
	return n
}

// fixture is a bound report: evidence, its VM reports and the roots.
func fixture(t *testing.T) (Evidence, [NonceSize]byte, chain) {
	t.Helper()
	c := newChain(t)
	nonce := testNonce()
	req := request(nonce)
	resp := response(t, c.leafKey, req, testBlocks(), []byte{0x03, 0x00, 0x02, 0x00, 'v', '1'})
	return Evidence{Request: req, Response: resp, CertChain: c.certs}, nonce, c
}

func vmReports(nonce [NonceSize]byte, ev Evidence) map[string]VMReport {
	rd := boundReportData(nonce, ev)
	return map[string]VMReport{
		VMFormatSEVSNPReport: {Format: VMFormatSEVSNPReport, Data: snpReport(rd[:])},
		VMFormatTDXQuote:     {Format: VMFormatTDXQuote, Data: tdxQuote(rd[:])},
	}
}

func TestVerifyBoundReportYieldsGPUMeasuredClaims(t *testing.T) {
	ev, nonce, c := fixture(t)
	for name, vm := range vmReports(nonce, ev) {
		t.Run(name, func(t *testing.T) {
			claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if claims.Profile != ProfileGPUMeasured || claims.VMReportVerified {
				t.Errorf("Profile %q verified %v, want %q unverified", claims.Profile, claims.VMReportVerified, ProfileGPUMeasured)
			}
			if claims.Nonce != nonce {
				t.Errorf("Nonce %x, want %x", claims.Nonce, nonce)
			}
			want := testBlocks()
			if len(claims.Measurements) != len(want) {
				t.Fatalf("%d measurements, want %d", len(claims.Measurements), len(want))
			}
			for i, m := range claims.Measurements {
				if m.Index != want[i].index || m.ValueType != want[i].valueType ||
					!bytes.Equal(m.Value, want[i].value) || m.Class != ClassMeasured {
					t.Errorf("measurement %d = %+v, want %+v class %q", i, m, want[i], ClassMeasured)
				}
			}
			if !bytes.Equal(claims.OpaqueData, []byte{0x03, 0x00, 0x02, 0x00, 'v', '1'}) {
				t.Errorf("OpaqueData %x", claims.OpaqueData)
			}
			if claims.Device == nil || claims.Device.Subject.CommonName != "GPU device" {
				t.Errorf("Device %v, want the GPU leaf", claims.Device)
			}
		})
	}
}

func TestVerifyRefusesUnboundReport(t *testing.T) {
	ev, nonce, c := fixture(t)
	other := nonce
	other[0] ^= 0xFF
	for name, vm := range vmReports(other, ev) {
		t.Run(name, func(t *testing.T) {
			claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce})
			if !errors.Is(err, ErrUnbound) || claims != nil {
				t.Fatalf("Verify = %v, %v; want nil, ErrUnbound", claims, err)
			}
		})
	}
}

func TestVerify_RefusesReportDataNotCommittingToTheEvidence(t *testing.T) {
	ev, nonce, c := fixture(t)
	bound := boundReportData(nonce, ev)
	cases := map[string][]byte{
		"nonce zero-padded, no evidence digest": append(append([]byte{}, nonce[:]...), make([]byte, NonceSize)...),
		"first digest byte changed":             append([]byte{}, bound[:]...),
		"last digest byte changed":              append([]byte{}, bound[:]...),
	}
	cases["first digest byte changed"][NonceSize] ^= 0x01
	cases["last digest byte changed"][2*NonceSize-1] ^= 0x01
	for name, data := range cases {
		vms := map[string]VMReport{
			VMFormatSEVSNPReport: {Format: VMFormatSEVSNPReport, Data: snpReport(data)},
			VMFormatTDXQuote:     {Format: VMFormatTDXQuote, Data: tdxQuote(data)},
		}
		for format, vm := range vms {
			t.Run(name+"/"+format, func(t *testing.T) {
				claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce, VerifyVMReport: func(VMReport) error { return nil }})
				if !errors.Is(err, ErrUnbound) || claims != nil {
					t.Fatalf("Verify = %v, %v; want nil, ErrUnbound", claims, err)
				}
			})
		}
	}
}

// TestVerify_RefusesGPUReportSubstitutedUnderTheSameNonce shows the VM
// report binds one GPU report, not the challenge: another GPU report, valid
// and signed for the same nonce, is refused against a VM report bound to the
// first, even when the VM report verifies.
func TestVerify_RefusesGPUReportSubstitutedUnderTheSameNonce(t *testing.T) {
	ev, nonce, c := fixture(t)
	otherBlocks := testBlocks()
	otherBlocks[0].value = append([]byte{}, otherBlocks[0].value...)
	otherBlocks[0].value[0] ^= 0xFF
	otherDevice := newChain(t)
	cases := map[string]struct {
		ev    Evidence
		roots *x509.CertPool
	}{
		"same device, other measurements": {
			ev:    Evidence{Request: ev.Request, Response: response(t, c.leafKey, ev.Request, otherBlocks, nil), CertChain: ev.CertChain},
			roots: c.roots,
		},
		"another device": {
			ev:    Evidence{Request: ev.Request, Response: response(t, otherDevice.leafKey, ev.Request, testBlocks(), nil), CertChain: otherDevice.certs},
			roots: otherDevice.roots,
		},
	}
	for name, tc := range cases {
		// The substitute verifies on its own: it is a genuine GPU report
		// for this challenge, bound to a VM report of its own.
		if _, err := Verify(tc.ev, vmReports(nonce, tc.ev)[VMFormatSEVSNPReport], Options{Roots: tc.roots, Nonce: nonce}); err != nil {
			t.Fatalf("%s: substitute does not verify bound to its own VM report: %v", name, err)
		}
		for format, vm := range vmReports(nonce, ev) {
			t.Run(name+"/"+format, func(t *testing.T) {
				asked := 0
				verify := func(VMReport) error { asked++; return nil }
				claims, err := Verify(tc.ev, vm, Options{Roots: tc.roots, Nonce: nonce, VerifyVMReport: verify})
				if !errors.Is(err, ErrUnbound) || claims != nil {
					t.Fatalf("Verify = %v, %v; want nil, ErrUnbound", claims, err)
				}
				if asked != 0 {
					t.Fatalf("VM verifier asked %d times about a substituted GPU report, want 0", asked)
				}
			})
		}
	}
}

func TestEvidenceDigest_CommitsToEveryPart(t *testing.T) {
	ev, _, _ := fixture(t)
	base := evidenceDigest(ev)
	flip := func(b []byte, i int) []byte {
		b = append([]byte{}, b...)
		b[i] ^= 0x01
		return b
	}
	variants := map[string]Evidence{
		"request":          {Request: flip(ev.Request, len(ev.Request)-1), Response: ev.Response, CertChain: ev.CertChain},
		"response":         {Request: ev.Request, Response: flip(ev.Response, len(ev.Response)-1), CertChain: ev.CertChain},
		"leaf certificate": {Request: ev.Request, Response: ev.Response, CertChain: [][]byte{flip(ev.CertChain[0], 10), ev.CertChain[1]}},
		"chain truncated":  {Request: ev.Request, Response: ev.Response, CertChain: ev.CertChain[:1]},
		"boundary shifted": {Request: append(append([]byte{}, ev.Request...), ev.Response[0]), Response: ev.Response[1:], CertChain: ev.CertChain},
	}
	for name, v := range variants {
		if evidenceDigest(v) == base {
			t.Errorf("%s changed, digest unchanged", name)
		}
	}
	if evidenceDigest(ev) != base {
		t.Fatal("digest not deterministic")
	}
}

// TestPublicAPI_ExportsOnlyVerify shows the evidence digest and the report
// data construction are no public API of their own (#3133): the package's
// only exported function is Verify.
func TestPublicAPI_ExportsOnlyVerify(t *testing.T) {
	fset := token.NewFileSet()
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read package dir: %v", err)
	}
	var exported []string
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, d := range f.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Name.IsExported() {
				exported = append(exported, fn.Name.Name)
			}
		}
	}
	if len(exported) != 1 || exported[0] != "Verify" {
		t.Fatalf("exported functions %v, want only Verify", exported)
	}
}

func TestVerifyRefusesBrokenChain(t *testing.T) {
	ev, nonce, c := fixture(t)
	vm := vmReports(nonce, ev)[VMFormatSEVSNPReport]
	otherRoots := newChain(t).roots
	cases := map[string]struct {
		ev    Evidence
		roots *x509.CertPool
	}{
		"another vendor root":  {ev: ev, roots: otherRoots},
		"no roots":             {ev: ev, roots: nil},
		"missing intermediate": {ev: Evidence{Request: ev.Request, Response: ev.Response, CertChain: c.certs[:1]}, roots: c.roots},
		"no chain":             {ev: Evidence{Request: ev.Request, Response: ev.Response}, roots: c.roots},
		"expired":              {ev: ev, roots: c.roots},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			opts := Options{Roots: tc.roots, Nonce: testNonce()}
			if name == "expired" {
				opts.CurrentTime = time.Now().Add(48 * time.Hour)
			}
			claims, err := Verify(tc.ev, vm, opts)
			if !errors.Is(err, ErrChain) || claims != nil {
				t.Fatalf("Verify = %v, %v; want nil, ErrChain", claims, err)
			}
		})
	}
}

func TestVerify_RefusesUnfitLeaf(t *testing.T) {
	cases := map[string]struct {
		ca    bool
		usage x509.KeyUsage
	}{
		"CA leaf":                       {ca: true, usage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign},
		"leaf without digitalSignature": {ca: false, usage: x509.KeyUsageKeyAgreement},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			rootKey, leafKey := newKey(t, elliptic.P384()), newKey(t, elliptic.P384())
			root, _ := newCert(t, "GPU vendor root", true, rootKey, nil, nil)
			tmpl := &x509.Certificate{
				SerialNumber:          big.NewInt(time.Now().UnixNano()),
				Subject:               pkix.Name{CommonName: "GPU device"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				BasicConstraintsValid: true,
				IsCA:                  tc.ca,
				KeyUsage:              tc.usage,
			}
			leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, root, &leafKey.PublicKey, rootKey)
			if err != nil {
				t.Fatalf("create leaf: %v", err)
			}
			roots := x509.NewCertPool()
			roots.AddCert(root)
			nonce := testNonce()
			req := request(nonce)
			resp := response(t, leafKey, req, testBlocks(), []byte{0x03, 0x00, 0x02, 0x00, 'v', '1'})
			ev := Evidence{Request: req, Response: resp, CertChain: [][]byte{leafDER}}
			vm := vmReports(nonce, ev)[VMFormatSEVSNPReport]
			claims, err := Verify(ev, vm, Options{Roots: roots, Nonce: nonce})
			if !errors.Is(err, ErrChain) || claims != nil {
				t.Fatalf("Verify = %v, %v; want nil, ErrChain", claims, err)
			}
		})
	}
}

func TestVerifyRefusesForgedReport(t *testing.T) {
	ev, nonce, c := fixture(t)
	vm := vmReports(nonce, ev)[VMFormatSEVSNPReport]
	otherKey := newChain(t).leafKey
	cases := map[string]Evidence{
		"measurement changed": func() Evidence {
			e := ev
			e.Response = append([]byte{}, ev.Response...)
			e.Response[16] ^= 0x01
			return e
		}(),
		"request nonce changed": func() Evidence {
			e := ev
			e.Request = append([]byte{}, ev.Request...)
			e.Request[4] ^= 0x01
			return e
		}(),
		"signed by another key": {
			Request:   ev.Request,
			Response:  response(t, otherKey, ev.Request, testBlocks(), nil),
			CertChain: ev.CertChain,
		},
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			v := vm
			if name == "request nonce changed" {
				v = vmReports([NonceSize]byte(e.Request[4:36]), e)[VMFormatSEVSNPReport]
			}
			claims, err := Verify(e, v, Options{Roots: c.roots, Nonce: nonce})
			if !errors.Is(err, ErrSignature) || claims != nil {
				t.Fatalf("Verify = %v, %v; want nil, ErrSignature", claims, err)
			}
		})
	}
}

func TestVerifyRefusesMalformedReport(t *testing.T) {
	ev, nonce, c := fixture(t)
	vm := vmReports(nonce, ev)[VMFormatSEVSNPReport]
	resign := func(req, body []byte) []byte {
		return append(append([]byte{}, body...), sign(t, c.leafKey, req, body)...)
	}
	body := ev.Response[:len(ev.Response)-96]
	withByte := func(b []byte, i int, v byte) []byte {
		out := append([]byte{}, b...)
		out[i] = v
		return out
	}
	unsigned := withByte(ev.Request, 2, 0x00)
	cases := map[string]Evidence{
		"empty response":       {Request: ev.Request, CertChain: ev.CertChain},
		"short request":        {Request: ev.Request[:20], Response: ev.Response, CertChain: ev.CertChain},
		"request not GET_MEAS": {Request: withByte(ev.Request, 1, 0xE1), Response: ev.Response, CertChain: ev.CertChain},
		"signature not asked":  {Request: unsigned, Response: resign(unsigned, body), CertChain: ev.CertChain},
		"SPDM 1.2":             {Request: withByte(ev.Request, 0, 0x12), Response: resign(withByte(ev.Request, 0, 0x12), withByte(body, 0, 0x12)), CertChain: ev.CertChain},
		"response code":        {Request: ev.Request, Response: resign(ev.Request, withByte(body, 1, 0x61)), CertChain: ev.CertChain},
		"block count":          {Request: ev.Request, Response: resign(ev.Request, withByte(body, 4, 3)), CertChain: ev.CertChain},
		"record length":        {Request: ev.Request, Response: resign(ev.Request, withByte(body, 5, body[5]+1)), CertChain: ev.CertChain},
		"not DMTF block":       {Request: ev.Request, Response: resign(ev.Request, withByte(body, 9, 0x02)), CertChain: ev.CertChain},
		"truncated signature":  {Request: ev.Request, Response: ev.Response[:len(ev.Response)-1], CertChain: ev.CertChain},
		"garbage certificate":  {Request: ev.Request, Response: ev.Response, CertChain: [][]byte{{0x30, 0x00}}},
	}
	for name, e := range cases {
		t.Run(name, func(t *testing.T) {
			claims, err := Verify(e, vm, Options{Roots: c.roots, Nonce: nonce})
			if err == nil || claims != nil {
				t.Fatalf("Verify = %v, %v; want a refusal", claims, err)
			}
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrSignature) && !errors.Is(err, ErrChain) {
				t.Fatalf("Verify error %v matches no refusal", err)
			}
		})
	}
}

func TestVerifyRefusesUnusableVMReport(t *testing.T) {
	ev, nonce, c := fixture(t)
	cases := map[string]VMReport{
		"unknown format":   {Format: "cca-token", Data: snpReport(nonce[:])},
		"short SNP report": {Format: VMFormatSEVSNPReport, Data: snpReport(nonce[:])[:0x8F]},
		"short TD quote":   {Format: VMFormatTDXQuote, Data: tdxQuote(nonce[:])[:600]},
		"TD quote v5":      {Format: VMFormatTDXQuote, Data: append([]byte{5, 0}, tdxQuote(nonce[:])[2:]...)},
		"not a TDX quote":  {Format: VMFormatTDXQuote, Data: append(append([]byte{}, tdxQuote(nonce[:])[:4]...), append([]byte{0, 0, 0, 0}, tdxQuote(nonce[:])[8:]...)...)},
	}
	for name, vm := range cases {
		t.Run(name, func(t *testing.T) {
			claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce})
			if !errors.Is(err, ErrVMReport) || claims != nil {
				t.Fatalf("Verify = %v, %v; want nil, ErrVMReport", claims, err)
			}
		})
	}
}

// The leaf's curve selects the transcript hash and the signature width: a
// report signed on P-256 or P-521 verifies, a signature of another curve's
// width is malformed, and a curve SPDM names no hash for is refused although
// the leaf signed the report.
func TestVerify_LeafCurves(t *testing.T) {
	cases := map[string]struct {
		curve   elliptic.Curve
		sigSize int // the signature is cut to this many bytes
		want    error
	}{
		"P-256 leaf":                          {curve: elliptic.P256(), sigSize: 64},
		"P-521 leaf":                          {curve: elliptic.P521(), sigSize: 132},
		"P-521 leaf with a 64-byte signature": {curve: elliptic.P521(), sigSize: 64, want: ErrMalformed},
		"P-224 leaf":                          {curve: elliptic.P224(), sigSize: 56, want: ErrSignature},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newChainWithLeaf(t, tc.curve)
			nonce := testNonce()
			req := request(nonce)
			resp := response(t, c.leafKey, req, testBlocks(), nil)
			fullSize := 2 * ((tc.curve.Params().BitSize + 7) / 8)
			resp = resp[:len(resp)-fullSize+tc.sigSize]
			ev := Evidence{Request: req, Response: resp, CertChain: c.certs}
			claims, err := Verify(ev, vmReports(nonce, ev)[VMFormatSEVSNPReport], Options{Roots: c.roots, Nonce: nonce})
			if !errors.Is(err, tc.want) {
				t.Fatalf("Verify: %v, want %v", err, tc.want)
			}
			if (claims != nil) != (tc.want == nil) {
				t.Fatalf("Verify claims = %v with error %v", claims, err)
			}
		})
	}
}

// Each report is signed and bound, so only the field under test refuses it.
func TestVerify_OpaqueAndVersionRefusals(t *testing.T) {
	ev, nonce, c := fixture(t)

	// The fixture's opaque data is 6 bytes, its P-384 signature 96. The
	// length claims one byte more than both together.
	const opaqueSize, sigSize = 6, 96
	body := append([]byte{}, ev.Response[:len(ev.Response)-sigSize]...)
	binary.LittleEndian.PutUint16(body[len(body)-opaqueSize-2:], opaqueSize+sigSize+1)
	longOpaque := ev
	longOpaque.Response = append(body, sign(t, c.leafKey, ev.Request, body)...)

	version1 := vmReports(nonce, ev)[VMFormatSEVSNPReport]
	binary.LittleEndian.PutUint32(version1.Data, 1)

	cases := map[string]struct {
		ev   Evidence
		vm   VMReport
		want error
	}{
		"opaque length above the bytes that remain": {ev: longOpaque, vm: vmReports(nonce, longOpaque)[VMFormatSEVSNPReport], want: ErrMalformed},
		"SNP report version 1":                      {ev: ev, vm: version1, want: ErrVMReport},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			claims, err := Verify(tc.ev, tc.vm, Options{Roots: c.roots, Nonce: nonce})
			if !errors.Is(err, tc.want) || claims != nil {
				t.Fatalf("Verify = %v, %v; want nil, %v", claims, err, tc.want)
			}
		})
	}
}

// rawSNPReport hand-builds an unsigned 0x4A0-byte version-2 SNP report whose
// report data carries the nonce: bytes anyone can make without a confidential VM.
func rawSNPReport(nonce [NonceSize]byte, ev Evidence) VMReport {
	data := make([]byte, snpReportSize)
	binary.LittleEndian.PutUint32(data, 2)
	rd := boundReportData(nonce, ev)
	copy(data[snpReportDataOffset:], rd[:])
	return VMReport{Format: VMFormatSEVSNPReport, Data: data}
}

func TestVerify_RawVMReportYieldsNoConfidentialProfile(t *testing.T) {
	ev, nonce, c := fixture(t)
	claims, err := Verify(ev, rawSNPReport(nonce, ev), Options{Roots: c.roots, Nonce: nonce})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Profile == "gpu-confidential" {
		t.Fatalf("Profile = %q from a raw, unverified VM report", claims.Profile)
	}
	if claims.VMReportVerified {
		t.Fatal("VMReportVerified = true for a raw VM report")
	}
}

// A GPU report bound to a VM report the caller's VM report verifier verified
// yields gpu-confidential claims; the verifier sees the VM report as given.
func TestVerify_VerifiedVMReportYieldsConfidentialClaims(t *testing.T) {
	ev, nonce, c := fixture(t)
	for name, vm := range vmReports(nonce, ev) {
		t.Run(name, func(t *testing.T) {
			var seen []VMReport
			verify := func(r VMReport) error {
				seen = append(seen, r)
				return nil
			}
			claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce, VerifyVMReport: verify})
			if err != nil {
				t.Fatalf("Verify: %v", err)
			}
			if claims.Profile != "gpu-confidential" || !claims.VMReportVerified {
				t.Fatalf("Profile %q verified %v, want gpu-confidential verified", claims.Profile, claims.VMReportVerified)
			}
			if len(seen) != 1 || seen[0].Format != vm.Format || !bytes.Equal(seen[0].Data, vm.Data) {
				t.Fatalf("VerifyVMReport saw %d reports, want the one VM report", len(seen))
			}
			if claims.Nonce != nonce || len(claims.Measurements) != len(testBlocks()) || claims.Device == nil {
				t.Fatalf("claims %+v lack the GPU report's nonce, measurements or device", claims)
			}
		})
	}
}

// A VM report the caller's verifier refuses refuses the GPU report: no
// claims, ErrVMReport wrapping the verifier's error.
func TestVerify_RefusesVMReportVerifierFailure(t *testing.T) {
	ev, nonce, c := fixture(t)
	cause := errors.New("vcek chain does not reach the AMD root")
	for name, vm := range vmReports(nonce, ev) {
		t.Run(name, func(t *testing.T) {
			verify := func(VMReport) error { return cause }
			claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce, VerifyVMReport: verify})
			if claims != nil || !errors.Is(err, ErrVMReport) || !errors.Is(err, cause) {
				t.Fatalf("Verify = %v, %v; want nil, ErrVMReport wrapping the cause", claims, err)
			}
		})
	}
}

// An unbound report is refused even when the VM report verifies: the VM
// verifier never turns an unbound GPU report into gpu-confidential claims.
func TestVerify_RefusesUnboundReportWithVerifiedVMReport(t *testing.T) {
	ev, nonce, c := fixture(t)
	other := nonce
	other[0] ^= 0xFF
	for name, vm := range vmReports(other, ev) {
		t.Run(name, func(t *testing.T) {
			called := false
			verify := func(VMReport) error {
				called = true
				return nil
			}
			claims, err := Verify(ev, vm, Options{Roots: c.roots, Nonce: nonce, VerifyVMReport: verify})
			if claims != nil || !errors.Is(err, ErrUnbound) {
				t.Fatalf("Verify = %v, %v; want nil, ErrUnbound", claims, err)
			}
			if called {
				t.Fatal("VerifyVMReport called for an unbound report")
			}
		})
	}
}

func TestVerify_RefusesAnotherChallengeNonce(t *testing.T) {
	ev, nonce, c := fixture(t)
	other := nonce
	other[0] ^= 0xFF
	// A recorded, validly signed and bound pair, replayed to a verifier
	// whose own challenge differs.
	_, err := Verify(ev, rawSNPReport(nonce, ev), Options{Roots: c.roots, Nonce: other})
	if !errors.Is(err, ErrNonce) {
		t.Fatalf("Verify with another challenge: %v, want ErrNonce", err)
	}
}

func TestVerify_RefusesEmptyExpectedNonce(t *testing.T) {
	ev, nonce, c := fixture(t)
	_, err := Verify(ev, rawSNPReport(nonce, ev), Options{Roots: c.roots})
	if !errors.Is(err, ErrNonce) {
		t.Fatalf("Verify without an expected nonce: %v, want ErrNonce", err)
	}
}

func TestVerify_RefusesIncompleteMeasurementSet(t *testing.T) {
	c := newChain(t)
	nonce := testNonce()
	opaque := []byte{0x03, 0x00, 0x02, 0x00, 'v', '1'}
	dup := testBlocks()
	dup[1].index = dup[0].index
	cases := map[string]struct {
		req    func() []byte
		blocks []block
	}{
		// Param2 0x01 asks for measurement 1 only, not all (0xFF).
		"one measurement requested": {func() []byte { r := request(nonce); r[3] = 0x01; return r }, testBlocks()},
		"duplicate block index":     {func() []byte { return request(nonce) }, dup},
		// The request names slot 1; the response is signed for slot 0.
		"response slot differs": {func() []byte { r := request(nonce); r[len(r)-1] = 0x01; return r }, testBlocks()},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			req := tc.req()
			ev := Evidence{Request: req, Response: response(t, c.leafKey, req, tc.blocks, opaque), CertChain: c.certs}
			_, err := Verify(ev, rawSNPReport(nonce, ev), Options{Roots: c.roots, Nonce: nonce})
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("Verify: %v, want ErrMalformed", err)
			}
		})
	}
}
