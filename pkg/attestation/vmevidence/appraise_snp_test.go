package vmevidence_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math/big"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/veraison/corim/comid"
	"github.com/veraison/corim/corim"
	cose "github.com/veraison/go-cose"
	"github.com/veraison/swid"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/collateral"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vmevidence"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// bindingNonce and otherBindingNonce are 32-byte verifier nonces.
var bindingNonce, otherBindingNonce = bytes.Repeat([]byte{0x4e}, 32), bytes.Repeat([]byte{0x6f}, 32)

// testSuite is the default key-encapsulation suite of the key-release
// contract.
const testSuite = "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"

// testBinding binds bindingNonce, the default parameters with one suite
// offered, and recipientKey.
func testBinding() vmevidence.SNPBinding {
	return vmevidence.SNPBinding{
		Domain:       vmevidence.BindingDomainKeyRelease,
		Suites:       []string{testSuite},
		Challenge:    bindingNonce,
		RecipientKey: &recipientKey.PublicKey,
	}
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

// vectorSPKI is a fixed P-256 SubjectPublicKeyInfo, made with openssl.
const vectorSPKI = "3059301306072a8648ce3d020106082a8648ce3d0301070342000466fbab1b4be7ff853c86b015ad3f3bdd3808545ab459a4046d9288dd5a10d2d6097aa38bd6f8471b69ae4e30728bfe748f8da194f215ff9ac8343c8b87e4efda"

// ReportData follows the key-release contract byte for byte: the expected
// values were computed outside this code (Python hashlib) as
// H(domain || P || nonce || SPKI), right-padded to 64 bytes, with P the
// uint16-length-prefixed hash name, the uint16 suite count and each
// uint16-length-prefixed suite, and the nonce the bytes 0x00 to 0x1f. The
// key-release package's own digests must agree.
func TestSNPBinding_ReportDataMatchesTheContractVectors(t *testing.T) {
	der, err := hex.DecodeString(vectorSPKI)
	if err != nil {
		t.Fatal(err)
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		t.Fatalf("parse SPKI: %v", err)
	}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	cases := []struct {
		domain string
		hash   types.HashName
		suites []string
		want   string
	}{
		{vmevidence.BindingDomainKeyRelease, types.HashSHA384, []string{testSuite},
			"a68d5a01936e428c7261bb13db5624f7e2f70f042c4a99dbb21c800738f1400b58faa3c97ec924da6e322d751ad94a1f00000000000000000000000000000000"},
		// No hash named is the default, SHA-512, written into P by name.
		{vmevidence.BindingDomainVTPM, "", nil,
			"9618755e4701a3510de87fd420b32180a75e986e6aca2852c84c143d444e62402f9d47e6033eef58217b5b86406002e0415e044a4c1a6bb1ee1969fdb17a147b"},
	}
	for _, tc := range cases {
		got, err := vmevidence.SNPBinding{Domain: tc.domain, Hash: tc.hash, Suites: tc.suites, Challenge: nonce, RecipientKey: key}.ReportData()
		if err != nil {
			t.Fatalf("%s %s: %v", tc.domain, tc.hash, err)
		}
		if hex.EncodeToString(got[:]) != tc.want {
			t.Errorf("%s %s %v: REPORT_DATA = %x, want %s", tc.domain, tc.hash, tc.suites, got, tc.want)
		}
		name := string(tc.hash)
		if name == "" {
			name = keyrelease.DefaultBindingHash
		}
		params := keyrelease.Params{BindingHash: name}
		for _, s := range tc.suites {
			params.Suites = append(params.Suites, keyrelease.Suite(s))
		}
		digest := keyrelease.BindingDigest
		if tc.domain == vmevidence.BindingDomainVTPM {
			digest = keyrelease.VTPMBindingDigest
		}
		krd, err := digest(params, nonce, der)
		if err != nil {
			t.Fatalf("keyrelease %s: %v", tc.domain, err)
		}
		if !bytes.Equal(krd, got[:]) {
			t.Errorf("%s %s: REPORT_DATA %x, keyrelease computes %x", tc.domain, tc.hash, got, krd)
		}
	}
}

// crlSpec shapes a test CRL.
type crlSpec struct {
	revoked                []*big.Int
	thisUpdate, nextUpdate time.Time
	exts                   []pkix.Extension
	entries                []x509.RevocationListEntry // after those of revoked
}

// currentCRL lists nothing and is current for the next day.
func currentCRL() crlSpec {
	now := time.Now()
	return crlSpec{thisUpdate: now.Add(-time.Hour), nextUpdate: now.Add(24 * time.Hour)}
}

// signCRL issues a CRL as issuer, signed by key.
func signCRL(t *testing.T, spec crlSpec, issuer *x509.Certificate, key crypto.Signer) []byte {
	t.Helper()
	tmpl := &x509.RevocationList{
		Number:             big.NewInt(1),
		ThisUpdate:         spec.thisUpdate,
		NextUpdate:         spec.nextUpdate,
		SignatureAlgorithm: x509.SHA384WithRSAPSS,
		ExtraExtensions:    spec.exts,
	}
	for _, serial := range spec.revoked {
		tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, x509.RevocationListEntry{SerialNumber: serial, RevocationTime: spec.thisUpdate})
	}
	tmpl.RevokedCertificateEntries = append(tmpl.RevokedCertificateEntries, spec.entries...)
	der, err := x509.CreateRevocationList(rand.Reader, tmpl, issuer, key)
	if err != nil {
		t.Fatalf("create CRL: %v", err)
	}
	return der
}

// arkCRL is spec issued by f's ARK.
func arkCRL(t *testing.T, f *snpFixture, spec crlSpec) []byte {
	t.Helper()
	ark, _ := amdKeys(t)
	return signCRL(t, spec, f.ark, ark)
}

// askCRL is spec issued by f's ASK, covering the VCEKs it issued.
func askCRL(t *testing.T, f *snpFixture, spec crlSpec) []byte {
	t.Helper()
	_, ask := amdKeys(t)
	return signCRL(t, spec, f.ask, ask)
}

// fakeCollateral is a tenant's collateral cache: CRLs per product, signed
// CoRIMs by name and the reference signers' pinned keys.
type fakeCollateral struct {
	crls    map[string][][]byte
	err     error
	corims  map[string][]byte
	signers []crypto.PublicKey
	refErr  error
}

func (c fakeCollateral) AMDCRLs(_ context.Context, product string) ([][]byte, error) {
	return c.crls[product], c.err
}

func (c fakeCollateral) ReferenceValues(_ context.Context, name string) ([]byte, error) {
	return c.corims[name], c.refErr
}

func (c fakeCollateral) ReferenceSigners(context.Context) ([]*x509.Certificate, []crypto.PublicKey, error) {
	return nil, c.signers, nil
}

// refSignerKey is the tenant's reference signer.
var refSignerKey = mustP256()

// launchIn is a reference value naming digest under alg in the named
// register reg of the vendor/model environment.
func launchIn(vendor, model, reg string, alg uint64, digest []byte) comid.ReferenceValue {
	m, err := refvalue.NewRegisterMeasurement(reg)
	if err != nil {
		panic(err)
	}
	return launchMeasurement(vendor, model, m, alg, digest)
}

// launchInPCR is a reference value naming digest under alg in the numbered
// register pcr of the vendor/model environment.
func launchInPCR(vendor, model string, pcr uint64, alg uint64, digest []byte) comid.ReferenceValue {
	m, err := comid.NewMeasurement(pcr, comid.UintType)
	if err != nil {
		panic(err)
	}
	return launchMeasurement(vendor, model, m, alg, digest)
}

func launchMeasurement(vendor, model string, m *comid.Measurement, alg uint64, digest []byte) comid.ReferenceValue {
	class := comid.NewClassOID("1.3.6.1.4.1.3704")
	class.SetVendor(vendor).SetModel(model)
	m.AddDigest(alg, digest)
	return comid.ReferenceValue{
		Environment:  comid.Environment{Class: class},
		Measurements: *comid.NewMeasurements().AddMeasurement(m),
	}
}

// lowMinSVN is a signed TCB minimum the test TCB clears: bootloader 1.
const lowMinSVN = 1

// snpLaunch is a reference value naming an SEV-SNP launch measurement of
// product with the signed minimum lowMinSVN.
func snpLaunch(product string, alg uint64, digest []byte) comid.ReferenceValue {
	m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterSNPMeasurement)
	if err != nil {
		panic(err)
	}
	return launchMeasurement(vmevidence.SNPReferenceVendor, vmevidence.SNPProductModel(product), m.SetMinSVN(lowMinSVN), alg, digest)
}

// unsignedSNPCoRIM is a CoRIM carrying rvs, before it is signed.
func unsignedSNPCoRIM(t *testing.T, rvs ...comid.ReferenceValue) []byte {
	t.Helper()
	c := comid.NewComid().SetTagIdentity("snp-guest", 0)
	for _, rv := range rvs {
		if c = c.AddReferenceValue(rv); c == nil {
			t.Fatal("comid builder rejected a reference value")
		}
	}
	unsigned, err := corim.NewUnsignedCorim().SetID("snp-guest").AddComid(*c).ToCBOR()
	if err != nil {
		t.Fatalf("unsigned corim: %v", err)
	}
	return unsigned
}

// signedSNPCoRIM is a CoRIM carrying rvs, signed by key.
func signedSNPCoRIM(t *testing.T, key *ecdsa.PrivateKey, rvs ...comid.ReferenceValue) []byte {
	t.Helper()
	unsigned := unsignedSNPCoRIM(t, rvs...)
	signed, err := refvalue.Sign(context.Background(), unsigned, key, cose.AlgorithmES256, "tenant reference signer")
	if err != nil {
		t.Fatalf("sign corim: %v", err)
	}
	return signed
}

// collateralFor caches what AMD publishes, a current, empty CRL from each
// fixture's ARK and none from its ASK, under the product its ARK names, and
// reference values "snp-guest" naming, for each such product, the fixture's
// measurement and another, signed by refSignerKey.
func collateralFor(t *testing.T, fs ...*snpFixture) fakeCollateral {
	t.Helper()
	c := fakeCollateral{
		crls:    map[string][][]byte{},
		corims:  map[string][]byte{},
		signers: []crypto.PublicKey{&refSignerKey.PublicKey},
	}
	var rvs []comid.ReferenceValue
	for _, f := range fs {
		product := strings.TrimPrefix(f.ark.Subject.CommonName, "ARK-")
		c.crls[product] = [][]byte{arkCRL(t, f, currentCRL())}
		rvs = append(rvs, snpLaunch(product, swid.Sha384, bytes.Repeat([]byte{0x01}, 48)), snpLaunch(product, swid.Sha384, measurement()))
	}
	c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, rvs...)
	return c
}

func TestAppraiseSNP_RefusesWithoutCurrentRevocationCollateral(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	genoa := newSNPFixture(t, genoaLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	arkKey, askKey := amdKeys(t)
	now := time.Now()
	milan := func(ders ...[]byte) fakeCollateral {
		c := collateralFor(t, f)
		c.crls = map[string][][]byte{"Milan": ders}
		return c
	}
	current := func() []byte { return askCRL(t, f, currentCRL()) }
	stale := crlSpec{thisUpdate: now.Add(-48 * time.Hour), nextUpdate: now.Add(-time.Minute)}
	early := crlSpec{thisUpdate: now.Add(time.Hour), nextUpdate: now.Add(48 * time.Hour)}
	revoking := func(serial *big.Int) crlSpec {
		return crlSpec{revoked: []*big.Int{big.NewInt(7), serial}, thisUpdate: now.Add(-time.Hour), nextUpdate: now.Add(time.Hour)}
	}

	// A list that is current and signed by the right issuer, but may leave a
	// revoked certificate out.
	partial := func(oid asn1.ObjectIdentifier, critical bool, value []byte) crlSpec {
		spec := currentCRL()
		spec.exts = []pkix.Extension{{Id: oid, Critical: critical, Value: value}}
		return spec
	}
	baseNumber := []byte{0x02, 0x01, 0x01}                // BaseCRLNumber 1
	onlyUserCerts := []byte{0x30, 0x03, 0x81, 0x01, 0xFF} // onlyContainsUserCerts TRUE
	delta := partial(asn1.ObjectIdentifier{2, 5, 29, 27}, true, baseNumber)
	lenientDelta := partial(asn1.ObjectIdentifier{2, 5, 29, 27}, false, baseNumber)
	scoped := partial(asn1.ObjectIdentifier{2, 5, 29, 28}, true, onlyUserCerts)
	unknownCritical := partial(asn1.ObjectIdentifier{2, 999, 1}, true, []byte{0x05, 0x00})
	lenientScope := partial(asn1.ObjectIdentifier{2, 5, 29, 28}, false, onlyUserCerts)

	cases := []struct {
		name string
		coll vmevidence.SNPCollateral
		want error
	}{
		{name: "no collateral", coll: nil, want: vmevidence.ErrCollateral},
		{name: "no CRL cached", coll: fakeCollateral{}, want: vmevidence.ErrCollateral},
		{name: "only another product's CRL", coll: fakeCollateral{crls: map[string][][]byte{"Genoa": {arkCRL(t, genoa, currentCRL())}}}, want: vmevidence.ErrCollateral},
		{name: "cache error", coll: fakeCollateral{err: errors.New("cache down")}, want: vmevidence.ErrCollateral},
		{name: "malformed CRL", coll: milan([]byte{0x30, 0x03, 0x02, 0x01, 0x01}, current()), want: vmevidence.ErrCollateral},
		{name: "stale CRL", coll: milan(arkCRL(t, f, stale), current()), want: vmevidence.ErrCollateral},
		{name: "CRL not yet valid", coll: milan(arkCRL(t, f, early), current()), want: vmevidence.ErrCollateral},
		{name: "only the ASK's CRL", coll: milan(current()), want: vmevidence.ErrCollateral},
		{name: "CRL forged under the ARK's name", coll: milan(signCRL(t, currentCRL(), f.ark, askKey), current()), want: vmevidence.ErrCollateral},
		{name: "ASK revoked", coll: milan(arkCRL(t, f, revoking(f.ask.SerialNumber)), current()), want: vmevidence.ErrRevoked},
		{name: "ASK revoked, no ASK CRL", coll: milan(arkCRL(t, f, revoking(f.ask.SerialNumber))), want: vmevidence.ErrRevoked},
		// AMD publishes no CRL of an ASK, but one the cache holds is
		// enforced, never skipped.
		{name: "ASK's CRL stale", coll: milan(arkCRL(t, f, currentCRL()), askCRL(t, f, stale)), want: vmevidence.ErrCollateral},
		{name: "ASK's CRL not yet valid", coll: milan(arkCRL(t, f, currentCRL()), askCRL(t, f, early)), want: vmevidence.ErrCollateral},
		{name: "CRL forged under the ASK's name", coll: milan(arkCRL(t, f, currentCRL()), signCRL(t, currentCRL(), f.ask, arkKey)), want: vmevidence.ErrCollateral},
		{name: "ARK's CRL is a delta list", coll: milan(arkCRL(t, f, delta)), want: vmevidence.ErrCollateral},
		{name: "ARK's CRL is a delta list not marked critical", coll: milan(arkCRL(t, f, lenientDelta)), want: vmevidence.ErrCollateral},
		{name: "ARK's CRL has a limited scope", coll: milan(arkCRL(t, f, scoped)), want: vmevidence.ErrCollateral},
		{name: "ARK's CRL has a limited scope not marked critical", coll: milan(arkCRL(t, f, lenientScope)), want: vmevidence.ErrCollateral},
		{name: "ARK's CRL has an unknown critical extension", coll: milan(arkCRL(t, f, unknownCritical)), want: vmevidence.ErrCollateral},
		{name: "ARK's complete CRL beside a delta list", coll: milan(arkCRL(t, f, currentCRL()), arkCRL(t, f, delta)), want: vmevidence.ErrCollateral},
		{name: "ASK's CRL is a delta list", coll: milan(arkCRL(t, f, currentCRL()), askCRL(t, f, delta)), want: vmevidence.ErrCollateral},
		{name: "ASK's CRL has a limited scope", coll: milan(arkCRL(t, f, currentCRL()), askCRL(t, f, scoped)), want: vmevidence.ErrCollateral},
		{name: "ASK current, signing key revoked", coll: milan(arkCRL(t, f, currentCRL()), askCRL(t, f, revoking(f.leaf.SerialNumber))), want: vmevidence.ErrRevoked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := v.AppraiseSNP(context.Background(), tc.coll, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, tc.want) {
				t.Fatalf("AppraiseSNP error = %v, want %v", err, tc.want)
			}
			if got != nil {
				t.Errorf("AppraiseSNP returned %+v with a refusal", got)
			}
		})
	}

	affirmed := []struct {
		name string
		coll vmevidence.SNPCollateral
	}{
		// All AMD publishes: a list of the ARK, none of the ASK.
		{name: "only the ARK's CRL", coll: milan(arkCRL(t, f, currentCRL()))},
		{name: "current CRLs of the ARK and the ASK", coll: milan(arkCRL(t, f, currentCRL()), current())},
		{name: "CRLs revoking no chain member", coll: milan(arkCRL(t, f, revoking(big.NewInt(8))), askCRL(t, f, revoking(big.NewInt(9))))},
	}
	for _, tc := range affirmed {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := v.AppraiseSNP(context.Background(), tc.coll, report, f.chain(), testBinding(), snpReference()); err != nil {
				t.Fatalf("AppraiseSNP: %v", err)
			}
		})
	}
}

// reissueASK is f with its ASK's key certified again by parent, whose key is
// signer, under the key usage usage: zero leaves the extension out.
func reissueASK(t *testing.T, f *snpFixture, usage x509.KeyUsage, parent *x509.Certificate, signer crypto.Signer) *snpFixture {
	t.Helper()
	_, ask := amdKeys(t)
	out := *f
	out.ask = mustCert(t, &x509.Certificate{
		SerialNumber:          f.ask.SerialNumber,
		Subject:               f.ask.Subject,
		NotBefore:             f.ask.NotBefore,
		NotAfter:              f.ask.NotAfter,
		KeyUsage:              usage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}, parent, &ask.PublicKey, signer)
	return &out
}

// A list authenticates only under an issuer that carries the CRL Sign key
// usage: one with no Key Usage extension is refused like one with another
// usage.
func TestAppraiseSNP_RefusesAListWhoseIssuerLacksCRLSign(t *testing.T) {
	base := newSNPFixture(t, defaultLeaf())
	arkKey, _ := amdKeys(t)
	for _, tc := range []struct {
		name  string
		usage x509.KeyUsage
		want  error // nil: affirmed
	}{
		{name: "no Key Usage extension", want: vmevidence.ErrCollateral},
		{name: "Cert Sign alone", usage: x509.KeyUsageCertSign, want: vmevidence.ErrCollateral},
		{name: "Cert Sign and CRL Sign", usage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := reissueASK(t, base, tc.usage, base.ark, arkKey)
			if f.ask.KeyUsage != tc.usage {
				t.Fatalf("the ASK's key usage = %b, want %b", f.ask.KeyUsage, tc.usage)
			}
			v := snpVerifier(t, f)
			report := snpReportWith(t, f, boundData(t), withHostData)
			c := collateralFor(t, f)
			if _, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference()); err != nil {
				t.Fatalf("AppraiseSNP without a list of the ASK: %v", err)
			}
			// CreateRevocationList wants the usage of the issuer it is given;
			// base's ASK has it, with the same name and key.
			c.crls["Milan"] = append(c.crls["Milan"], askCRL(t, base, currentCRL()))
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// snpVerifierWithLists is a verifier for f whose collateral view holds lists
// beside the ARK's.
func snpVerifierWithLists(t *testing.T, f *snpFixture, lists ...[]byte) *vmevidence.Verifier {
	t.Helper()
	now := time.Now()
	b := snpBundle(t, f, now.Add(-time.Hour), now.Add(time.Hour))
	b.RevocationLists = append(b.RevocationLists, lists...)
	return collateralVerifier(t, f.ark, viewOf(t, testTenant, b))
}

// longerChain is a fixture whose ASK is certified by upper, an intermediate
// below the ARK, with upper's key and the DER chain without the root.
func longerChain(t *testing.T) (f *snpFixture, chain [][]byte, upper *x509.Certificate, upperKey *rsa.PrivateKey) {
	t.Helper()
	base := newSNPFixture(t, defaultLeaf())
	arkKey, _ := amdKeys(t)
	upperKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	caUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	upper = mustCert(t, &x509.Certificate{
		SerialNumber:          big.NewInt(20),
		Subject:               pkix.Name{CommonName: "SEV-Upper", Organization: []string{"Advanced Micro Devices"}},
		NotBefore:             base.ask.NotBefore,
		NotAfter:              base.ask.NotAfter,
		KeyUsage:              caUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SignatureAlgorithm:    x509.SHA384WithRSAPSS,
	}, base.ark, &upperKey.PublicKey, arkKey)
	f = reissueASK(t, base, caUsage, upper, upperKey)
	return f, append(f.chain(), upper.Raw), upper, upperKey
}

// AMD publishes no list only for a leaf its product's ASK or ASVK issued
// directly below the ARK: on a longer chain every certificate, the leaf
// included, needs a current list of its own issuer.
func TestAppraiseSNP_RefusesAFurtherIntermediateWithoutAList(t *testing.T) {
	f, chain, upper, upperKey := longerChain(t)
	ofASK, ofUpper := askCRL(t, f, currentCRL()), signCRL(t, currentCRL(), upper, upperKey)
	v := snpVerifierWithLists(t, f, ofASK, ofUpper)
	report := snpReportWith(t, f, boundData(t), withHostData)
	revoking := currentCRL()
	revoking.revoked = []*big.Int{f.ask.SerialNumber}

	for _, tc := range []struct {
		name  string
		lists [][]byte // beside the ARK's
		want  error    // nil: affirmed
	}{
		{name: "no list for it", want: vmevidence.ErrCollateral},
		{name: "only a list of its own", lists: [][]byte{ofASK}, want: vmevidence.ErrCollateral},
		{name: "no list for the leaf", lists: [][]byte{ofUpper}, want: vmevidence.ErrCollateral},
		{name: "a list that names it", lists: [][]byte{ofASK, signCRL(t, revoking, upper, upperKey)}, want: vmevidence.ErrRevoked},
		{name: "a list that does not name it", lists: [][]byte{ofASK, ofUpper}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collateralFor(t, f)
			c.crls["Milan"] = append(c.crls["Milan"], tc.lists...)
			got, err := v.AppraiseSNP(context.Background(), c, report, chain, testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// Verify says the collateral was checked only when the tenant's cache holds
// the list of every issuer on a longer chain.
func TestVerifySNP_ALongerChainNeedsTheListOfEveryIssuer(t *testing.T) {
	f, chain, upper, upperKey := longerChain(t)
	ofASK, ofUpper := askCRL(t, f, currentCRL()), signCRL(t, currentCRL(), upper, upperKey)
	revoking := currentCRL()
	revoking.revoked = []*big.Int{f.ask.SerialNumber}
	report := snpReportWith(t, f, testNonce, withHostData)

	for _, tc := range []struct {
		name  string
		lists [][]byte // beside the ARK's
		want  error    // nil: verified
	}{
		{name: "only the ARK's list", want: collateral.ErrCollateralUnavailable},
		{name: "no list of the further intermediate", lists: [][]byte{ofASK}, want: collateral.ErrCollateralUnavailable},
		{name: "no list of the leaf's issuer", lists: [][]byte{ofUpper}, want: collateral.ErrCollateralUnavailable},
		{name: "the further intermediate revoked the ASK", lists: [][]byte{ofASK, signCRL(t, revoking, upper, upperKey)}, want: collateral.ErrRevoked},
		{name: "every issuer's list", lists: [][]byte{ofASK, ofUpper}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := snpVerifierWithLists(t, f, tc.lists...).Verify(context.Background(), snpEvidence(report), chain, testNonce)
			if !errors.Is(err, tc.want) || (res == nil) != (tc.want != nil) {
				t.Fatalf("Verify = %+v, %v, want %v", res, err, tc.want)
			}
			if res != nil && !res.CollateralChecked {
				t.Error("CollateralChecked is false with every issuer's list")
			}
		})
	}
}

// Only a VCEK issued by its product's ASK and a VLEK issued by its product's
// ASVK go without a list of their issuer. The cache and the appraisal hold a
// leaf to the same rule, so each case runs against both.
func TestAppraiseSNP_RequiresTheListOfAnUnexpectedLeafIssuer(t *testing.T) {
	for _, tc := range []struct {
		name   string
		vlek   bool
		issuer string // empty: AMD's for the leaf's kind
		exempt bool
	}{
		{name: "VCEK under the ASK", exempt: true},
		{name: "VLEK under the ASVK", vlek: true, exempt: true},
		{name: "VCEK under an unknown issuer", issuer: "SEV-Other"},
		{name: "VCEK under the ASVK", issuer: "SEV-VLEK-Milan"},
		{name: "VCEK under another product's ASK", issuer: "SEV-Genoa"},
		{name: "VLEK under an unknown issuer", vlek: true, issuer: "SEV-Other"},
		{name: "VLEK under the ASK", vlek: true, issuer: "SEV-Milan"},
		{name: "VLEK under another product's ASVK", vlek: true, issuer: "SEV-VLEK-Genoa"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			spec := defaultLeaf()
			spec.vlek, spec.issuerName = tc.vlek, tc.issuer
			f := newSNPFixture(t, spec)
			signingKey := uint32(signingKeyVCEK)
			if tc.vlek {
				signingKey = signingKeyVLEK
			}
			unsigned := f.unsignedReport(boundData(t), signingKey)
			binary.LittleEndian.PutUint64(unsigned[offPolicy:], policyReserved17)
			withHostData(unsigned)
			report := f.sign(t, unsigned)
			list := askCRL(t, f, currentCRL())

			var wantCache, wantAppraisal error
			if !tc.exempt {
				wantCache, wantAppraisal = collateral.ErrCollateralUnavailable, vmevidence.ErrCollateral
			}
			without := collateralFor(t, f)
			with := collateralFor(t, f)
			with.crls["Milan"] = append(with.crls["Milan"], list)

			if _, err := snpVerifier(t, f).Verify(context.Background(), snpEvidence(report), f.chain(), boundData(t)); !errors.Is(err, wantCache) {
				t.Errorf("Verify without the issuer's list = %v, want %v", err, wantCache)
			}
			v := snpVerifierWithLists(t, f, list)
			got, err := v.AppraiseSNP(context.Background(), without, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, wantAppraisal) || (got == nil) != (wantAppraisal != nil) {
				t.Errorf("AppraiseSNP without the issuer's list = %+v, %v, want %v", got, err, wantAppraisal)
			}
			if _, err := v.AppraiseSNP(context.Background(), with, report, f.chain(), testBinding(), snpReference()); err != nil {
				t.Errorf("AppraiseSNP with the issuer's list: %v", err)
			}
		})
	}
}

// The appraisal and the collateral cache hold a list to the same rule of
// completeness, so each case runs against both.
func TestRevocationListCompletenessIsOneRule(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	arkKey, _ := amdKeys(t)
	now := time.Now()

	oidDelta := asn1.ObjectIdentifier{2, 5, 29, 27}
	oidScope := asn1.ObjectIdentifier{2, 5, 29, 28}
	oidUnknown := asn1.ObjectIdentifier{2, 999, 1}
	baseNumber := []byte{0x02, 0x01, 0x01}                // BaseCRLNumber 1
	onlyUserCerts := []byte{0x30, 0x03, 0x81, 0x01, 0xFF} // onlyContainsUserCerts TRUE
	null := []byte{0x05, 0x00}

	list := func(oid asn1.ObjectIdentifier, critical bool, value []byte) crlSpec {
		spec := currentCRL()
		spec.exts = []pkix.Extension{{Id: oid, Critical: critical, Value: value}}
		return spec
	}
	// The ASK is the certificate the list is asked about; 7 is another's
	// serial number.
	another := big.NewInt(7)
	entry := func(serial *big.Int, oid asn1.ObjectIdentifier, critical bool, value []byte) crlSpec {
		spec := currentCRL()
		spec.entries = []x509.RevocationListEntry{{
			SerialNumber:    serial,
			RevocationTime:  spec.thisUpdate,
			ExtraExtensions: []pkix.Extension{{Id: oid, Critical: critical, Value: value}},
		}}
		return spec
	}
	// CreateRevocationList writes a reason code as an extension that is not
	// critical.
	reasoned := currentCRL()
	reasoned.entries = []x509.RevocationListEntry{{SerialNumber: another, RevocationTime: reasoned.thisUpdate, ReasonCode: 1}}

	for _, tc := range []struct {
		name    string
		spec    crlSpec
		refused bool
	}{
		{name: "no further extension", spec: currentCRL()},
		{name: "delta list", spec: list(oidDelta, true, baseNumber), refused: true},
		{name: "delta list not marked critical", spec: list(oidDelta, false, baseNumber), refused: true},
		{name: "issuing distribution point", spec: list(oidScope, true, onlyUserCerts), refused: true},
		{name: "issuing distribution point not marked critical", spec: list(oidScope, false, onlyUserCerts), refused: true},
		{name: "unknown critical extension", spec: list(oidUnknown, true, null), refused: true},
		{name: "unknown extension not marked critical", spec: list(oidUnknown, false, null)},
		{name: "another's entry with an unknown critical extension", spec: entry(another, oidUnknown, true, null), refused: true},
		{name: "another's entry with an unknown extension not marked critical", spec: entry(another, oidUnknown, false, null)},
		{name: "another's entry with a reason code", spec: reasoned},
		{name: "the certificate's own entry with an unknown critical extension", spec: entry(f.ask.SerialNumber, oidUnknown, true, null), refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			crl := signCRL(t, tc.spec, f.ark, arkKey)
			var wantCache, wantAppraisal error
			if tc.refused {
				wantCache, wantAppraisal = collateral.ErrCollateralUnavailable, vmevidence.ErrCollateral
			}

			view := viewOf(t, testTenant, collateral.Bundle{RevocationLists: [][]byte{crl}})
			if err := view.CheckRevocation(collateral.VendorAMD, []*x509.Certificate{f.leaf, f.ask, f.ark}, now); !errors.Is(err, wantCache) {
				t.Errorf("CheckRevocation = %v, want %v", err, wantCache)
			}

			c := collateralFor(t, f)
			c.crls["Milan"] = [][]byte{crl}
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, wantAppraisal) || (got == nil) != tc.refused {
				t.Errorf("AppraiseSNP = %+v, %v, want %v", got, err, wantAppraisal)
			}
		})
	}
}

func hostData() []byte {
	return bytes.Repeat([]byte{0xA5}, 32)
}

// snpReference accepts the fixture's report: its measurement, VMPL 0, a
// floor at the test TCB and its host data.
func snpReference() vmevidence.SNPReference {
	return vmevidence.SNPReference{
		ReferenceValues: "snp-guest",
		VMPL:            0,
		TCBFloors:       map[string]vmevidence.SNPTCB{"Milan": testFloor()},
		HostData:        hostData(),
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
	v := snpVerifierFor(t, milan, genoa)
	coll := collateralFor(t, milan, genoa)
	report := snpReportWith(t, genoa, boundData(t), withHostData)

	ref := snpReference()
	high := testFloor()
	high.SNP = tcbSnp + 1
	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": testFloor(), "Genoa": high}
	if _, err := v.AppraiseSNP(context.Background(), coll, report, genoa.chain(), testBinding(), ref); !errors.Is(err, vmevidence.ErrTCBBelowFloor) {
		t.Fatalf("Genoa report under a Genoa floor above it: error = %v, want ErrTCBBelowFloor", err)
	}

	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": high}
	if _, err := v.AppraiseSNP(context.Background(), coll, report, genoa.chain(), testBinding(), ref); err != nil {
		t.Fatalf("Genoa report at its signed minimum with only a Milan floor above it: %v", err)
	}

	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": high, "Genoa": testFloor()}
	got, err := v.AppraiseSNP(context.Background(), coll, report, genoa.chain(), testBinding(), ref)
	if err != nil {
		t.Fatalf("Genoa report at the Genoa floor: %v", err)
	}
	if got.Product != "Genoa" {
		t.Errorf("Product = %q, want Genoa", got.Product)
	}
	got, err = v.AppraiseSNP(context.Background(), coll, snpReportWith(t, milan, boundData(t), withHostData), milan.chain(), testBinding(), ref)
	if !errors.Is(err, vmevidence.ErrTCBBelowFloor) || got != nil {
		t.Fatalf("Milan report under the Milan floor above it: %+v, %v, want ErrTCBBelowFloor", got, err)
	}
}

func withHostData(r []byte) { copy(r[offHostData:], hostData()) }

func TestAppraiseSNP_AffirmsAReportMeetingItsReference(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	coll := collateralFor(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)

	got, err := v.AppraiseSNP(context.Background(), coll, report, f.chain(), testBinding(), snpReference())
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
	v := snpVerifier(t, f)
	coll := collateralFor(t, f)
	ref := snpReference()
	ref.HostData = nil
	ref.VMPL = 2
	report := snpReportWith(t, f, boundData(t), func(r []byte) {
		binary.LittleEndian.PutUint32(r[offVMPL:], 2)
	})
	got, err := v.AppraiseSNP(context.Background(), coll, report, f.chain(), testBinding(), ref)
	if err != nil {
		t.Fatalf("AppraiseSNP: %v", err)
	}
	if got.VMPL != 2 {
		t.Errorf("VMPL = %d, want 2", got.VMPL)
	}
}

func TestAppraiseSNP_AffirmsATCBAboveTheFloor(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	coll := collateralFor(t, f)
	ref := snpReference()
	// Every SPL at or above its floor, the bootloader and microcode
	// strictly above.
	ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": {Bootloader: tcbBoot - 1, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode - 9}}
	report := snpReportWith(t, f, boundData(t), withHostData)
	got, err := v.AppraiseSNP(context.Background(), coll, report, f.chain(), testBinding(), ref)
	if err != nil {
		t.Fatalf("AppraiseSNP: %v", err)
	}
	want := vmevidence.SNPTCB{Bootloader: tcbBoot, TEE: tcbTee, SNP: tcbSnp, Microcode: tcbUcode}
	if got.TCB != want {
		t.Errorf("TCB = %+v, want the reported %+v", got.TCB, want)
	}
}

// tripleSpec shapes one SEV-SNP reference-value triple: its model, launch
// measurement and, when set, its HOST_DATA, signed TCB minimum, exact SVN
// (in a second launch measurement of the same digest when a minimum is set
// too), and instance (CHIP_ID).
type tripleSpec struct {
	model    string
	digest   []byte
	hostData []byte
	minSVN   *uint64
	svn      *uint64
	instance []byte
	group    []byte
	bare     []byte // a second launch digest, stating no minimum
}

func snpTriple(t *testing.T, spec tripleSpec) comid.ReferenceValue {
	t.Helper()
	class := comid.NewClassOID("1.3.6.1.4.1.3704")
	class.SetVendor(vmevidence.SNPReferenceVendor).SetModel(spec.model)
	env := comid.Environment{Class: class}
	if spec.instance != nil {
		inst, err := comid.NewBytesInstance(spec.instance)
		if err != nil {
			t.Fatalf("instance: %v", err)
		}
		env.Instance = inst
	}
	if spec.group != nil {
		group, err := comid.NewBytesGroup(spec.group)
		if err != nil {
			t.Fatalf("group: %v", err)
		}
		env.Group = group
	}
	launch := func() *comid.Measurement {
		m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterSNPMeasurement)
		if err != nil {
			t.Fatal(err)
		}
		if len(spec.digest) == sha256.Size {
			return m.AddDigest(swid.Sha256, spec.digest)
		}
		return m.AddDigest(swid.Sha384, spec.digest)
	}
	ms := comid.NewMeasurements()
	if spec.minSVN != nil || spec.svn == nil {
		m := launch()
		if spec.minSVN != nil {
			m.SetMinSVN(*spec.minSVN)
		}
		ms.AddMeasurement(m)
	}
	if spec.svn != nil {
		ms.AddMeasurement(launch().SetSVN(*spec.svn))
	}
	if spec.bare != nil {
		m, err := refvalue.NewRegisterMeasurement(refvalue.RegisterSNPMeasurement)
		if err != nil {
			t.Fatal(err)
		}
		ms.AddMeasurement(m.AddDigest(swid.Sha384, spec.bare))
	}
	if spec.hostData != nil {
		hd, err := refvalue.NewRegisterMeasurement(refvalue.RegisterSNPHostData)
		if err != nil {
			t.Fatal(err)
		}
		hd.SetRawValueBytes(spec.hostData, nil)
		ms.AddMeasurement(hd)
	}
	return comid.ReferenceValue{Environment: env, Measurements: *ms}
}

// Host data, TCB floor and instance come from the one signed triple whose
// launch measurement the report states, never from another triple.
func TestAppraiseSNP_HoldsAReportToOneSignedTriple(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	other := bytes.Repeat([]byte{0x01}, 48)
	milanModel := vmevidence.SNPProductModel("Milan")
	u := func(n uint64) *uint64 { return &n }
	above := testTCB() + 1 // the bootloader SPL one above the report's
	otherChip := bytes.Repeat([]byte{0x77}, 64)
	noPolicy := func(ref *vmevidence.SNPReference) { ref.HostData, ref.TCBFloors = nil, nil }
	lowPolicy := func(ref *vmevidence.SNPReference) {
		ref.HostData = nil
		ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": {Bootloader: 1}}
	}

	cases := []struct {
		name    string
		triples []tripleSpec
		ref     func(ref *vmevidence.SNPReference)
		want    error // nil: affirmed
	}{
		{name: "host data of the matching triple", ref: lowPolicy, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN), hostData: hostData()},
		}},
		// The report's HOST_DATA is in the CoRIM, but only in a triple of
		// another launch measurement.
		{name: "host data only in another triple", ref: lowPolicy, want: vmevidence.ErrHostData, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN), hostData: bytes.Repeat([]byte{0x5A}, 32)},
			{model: milanModel, digest: other, minSVN: u(lowMinSVN), hostData: hostData()},
		}},
		{name: "signed TCB minimum alone is a floor", ref: noPolicy, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(testTCB())},
		}},
		{name: "signed TCB minimum above the report", ref: lowPolicy, want: vmevidence.ErrTCBBelowFloor, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(above)},
		}},
		// A lower minimum in another triple does not lower the floor of
		// the triple that matches.
		{name: "a lower minimum in another triple", ref: lowPolicy, want: vmevidence.ErrTCBBelowFloor, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(above)},
			{model: milanModel, digest: other, minSVN: u(1)},
		}},
		// A floor stated in another triple does not floor this one.
		{name: "floor only in another triple", ref: noPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement()},
			{model: milanModel, digest: other, minSVN: u(testTCB())},
		}},
		// A policy floor raises a signed minimum; it never replaces one.
		{name: "no signed TCB minimum beside a policy floor", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement()},
		}},
		{name: "signed TCB minimum of zero", ref: noPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(0)},
		}},
		{name: "signed TCB minimum of zero beside a policy floor", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(0)},
		}},
		// Bytes 2 to 5 of a TCB_VERSION are reserved: no SPL is floored.
		{name: "signed TCB minimum of reserved bytes only", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(0x0000_FFFF_FFFF_0000)},
		}},
		{name: "signed TCB minimum with a reserved byte beside an SPL", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN | 1<<16)},
		}},
		// Each launch measurement states its own minimum.
		{name: "signed TCB minimum only on another launch digest of the triple", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: other, minSVN: u(lowMinSVN), bare: measurement()},
		}},
		{name: "policy floor above the signed TCB minimum", want: vmevidence.ErrTCBBelowFloor, ref: func(ref *vmevidence.SNPReference) {
			ref.HostData = nil
			editFloor(ref, func(f *vmevidence.SNPTCB) { f.SNP = tcbSnp + 1 })
		}, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(testTCB())},
		}},
		{name: "signed TCB minimum in a triple naming no product", ref: noPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: vmevidence.SNPReferenceModel, digest: measurement(), minSVN: u(testTCB())},
		}},
		// A signed exact SVN is never dropped for a minimum, even
		// when the report's TCB equals it.
		{name: "signed exact SVN beside a signed minimum", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN), svn: u(above)},
		}},
		{name: "signed exact SVN equal to the report", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN), svn: u(testTCB())},
		}},
		{name: "another product's triple", ref: lowPolicy, want: vmevidence.ErrReference, triples: []tripleSpec{
			{model: vmevidence.SNPProductModel("Genoa"), digest: measurement(), minSVN: u(lowMinSVN)},
		}},
		{name: "the report's own instance", ref: lowPolicy, triples: []tripleSpec{
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN), instance: f.chipID[:]},
		}},
		{name: "another instance", ref: lowPolicy, want: vmevidence.ErrInstance, triples: []tripleSpec{
			{model: vmevidence.SNPReferenceModel, digest: measurement(), instance: otherChip},
		}},
		// An unscoped triple of another measurement does not lift the
		// instance scope of the one that matches.
		{name: "another instance beside an unscoped triple", ref: lowPolicy, want: vmevidence.ErrInstance, triples: []tripleSpec{
			{model: vmevidence.SNPReferenceModel, digest: measurement(), instance: otherChip},
			{model: milanModel, digest: other, minSVN: u(lowMinSVN)},
		}},
		// Of two triples stating the measurement, one accepting the report
		// whole affirms it.
		{name: "one of two triples accepts", ref: lowPolicy, triples: []tripleSpec{
			{model: vmevidence.SNPReferenceModel, digest: measurement(), instance: otherChip},
			{model: milanModel, digest: measurement(), minSVN: u(lowMinSVN), hostData: hostData()},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := collateralFor(t, f)
			var rvs []comid.ReferenceValue
			for _, spec := range tc.triples {
				rvs = append(rvs, snpTriple(t, spec))
			}
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, rvs...)
			ref := snpReference()
			tc.ref(&ref)
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), ref)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("AppraiseSNP: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// Of two triples that both state the measurement and both refuse the report,
// the reason that comes first in the order below is given, in whichever
// order the CoRIM holds them.
func TestAppraiseSNP_TheOrderOfTheTriplesDoesNotChangeTheRefusal(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	low, above := uint64(lowMinSVN), testTCB()+1
	model := vmevidence.SNPProductModel("Milan")
	refused := []struct {
		name string
		spec tripleSpec
		want error
	}{
		{"TCB below the floor", tripleSpec{model: model, digest: measurement(), minSVN: &above}, vmevidence.ErrTCBBelowFloor},
		{"other host data", tripleSpec{model: model, digest: measurement(), minSVN: &low, hostData: bytes.Repeat([]byte{0x5A}, 32)}, vmevidence.ErrHostData},
		{"no signed TCB minimum", tripleSpec{model: model, digest: measurement()}, vmevidence.ErrReference},
		{"another instance", tripleSpec{model: model, digest: measurement(), minSVN: &low, instance: bytes.Repeat([]byte{0x77}, 64)}, vmevidence.ErrInstance},
	}
	ref := snpReference()
	ref.HostData, ref.TCBFloors = nil, nil
	for i, first := range refused {
		for _, second := range refused[i+1:] {
			t.Run(first.name+" and "+second.name, func(t *testing.T) {
				for _, order := range [][]tripleSpec{{first.spec, second.spec}, {second.spec, first.spec}} {
					c := collateralFor(t, f)
					c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpTriple(t, order[0]), snpTriple(t, order[1]))
					got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), ref)
					if !errors.Is(err, first.want) || got != nil {
						t.Errorf("AppraiseSNP = %+v, %v, want %v", got, err, first.want)
					}
				}
			})
		}
	}
}

// A VLEK-signed report may carry a masked, all-zero CHIP_ID, which names no
// chip: no instance selector accepts it, not even one of zeros.
func TestAppraiseSNP_RefusesAMaskedChipUnderAnInstance(t *testing.T) {
	spec := defaultLeaf()
	chip := spec.chipID
	spec.vlek, spec.chipID = true, [64]byte{}
	f := newSNPFixture(t, spec)
	v := snpVerifier(t, f)
	unsigned := f.unsignedReport(boundData(t), signingKeyVLEK)
	binary.LittleEndian.PutUint64(unsigned[offPolicy:], policyReserved17)
	withHostData(unsigned)
	report := f.sign(t, unsigned)

	minSVN := uint64(lowMinSVN)
	for _, tc := range []struct {
		name     string
		instance []byte
		want     error // nil: affirmed
	}{
		{name: "zero selector", instance: make([]byte, 64), want: vmevidence.ErrInstance},
		{name: "a real chip's selector", instance: chip[:], want: vmevidence.ErrInstance},
		{name: "no selector"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collateralFor(t, f)
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpTriple(t, tripleSpec{
				model: vmevidence.SNPProductModel("Milan"), digest: measurement(), minSVN: &minSVN, instance: tc.instance,
			}))
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, tc.want) || (got == nil) != (tc.want != nil) {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// signedUnchecked signs unsigned as a tool that does not check the digests of
// the CoMIDs it signs does; refvalue.Sign refuses a malformed one.
func signedUnchecked(t *testing.T, key *ecdsa.PrivateKey, unsigned []byte) []byte {
	t.Helper()
	signer, err := cose.NewSigner(cose.AlgorithmES256, key)
	if err != nil {
		t.Fatalf("cose signer: %v", err)
	}
	var c corim.SignedCorim
	if err := c.UnsignedCorim.FromCBOR(unsigned); err != nil {
		t.Fatalf("decode unsigned corim: %v", err)
	}
	c.Meta = *corim.NewMeta().SetSigner("tenant reference signer", nil)
	signed, err := c.Sign(signer)
	if err != nil {
		t.Fatalf("sign corim: %v", err)
	}
	return signed
}

// A malformed launch digest refuses the reference values wherever its triple
// stands in them, also after one that accepts the report.
func TestAppraiseSNP_RefusesAMalformedTripleInAnyOrder(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	minSVN := uint64(lowMinSVN)
	valid := tripleSpec{model: vmevidence.SNPProductModel("Milan"), digest: measurement(), minSVN: &minSVN}
	short := measurement()[:sha256.Size]
	malformed := valid
	malformed.digest = short

	// The CoMID builder refuses a digest of the wrong length, so the
	// malformed one is built as [SHA-256, 32 bytes] and its algorithm then
	// rewritten to SHA-384.
	entry := func(alg byte) []byte { return append([]byte{0x82, alg, 0x58, sha256.Size}, short...) }

	var texts []string
	for _, order := range [][]tripleSpec{{valid, malformed}, {malformed, valid}} {
		c := collateralFor(t, f)
		unsigned := unsignedSNPCoRIM(t, snpTriple(t, order[0]), snpTriple(t, order[1]))
		if n := bytes.Count(unsigned, entry(byte(swid.Sha256))); n != 1 {
			t.Fatalf("the CoRIM holds the short digest %d times, want once", n)
		}
		unsigned = bytes.Replace(unsigned, entry(byte(swid.Sha256)), entry(byte(swid.Sha384)), 1)
		c.corims["snp-guest"] = signedUnchecked(t, refSignerKey, unsigned)
		got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
		if !errors.Is(err, vmevidence.ErrReference) || got != nil {
			t.Fatalf("AppraiseSNP = %+v, %v, want ErrReference", got, err)
		}
		texts = append(texts, err.Error())
	}
	if texts[0] != texts[1] {
		t.Errorf("the order of the triples changes the refusal: %q, %q", texts[0], texts[1])
	}
}

// A selector that is present scopes its triple whatever its value: an empty
// one names no chip and no group.
func TestAppraiseSNP_RefusesAnEmptySelector(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	minSVN := uint64(lowMinSVN)
	valid := tripleSpec{model: vmevidence.SNPProductModel("Milan"), digest: measurement(), minSVN: &minSVN}
	instance, group := valid, valid
	instance.instance, group.group = []byte{0xAA}, []byte{0xAA}

	// The CoMID builder refuses an empty selector, so a one-byte value is
	// rewritten, at the same length, to an empty byte string.
	oneByte := []byte{0xD9, 0x02, 0x30, 0x41, 0xAA}
	empty := []byte{0xD9, 0x02, 0x30, 0x58, 0x00}

	for _, tc := range []struct {
		name string
		spec tripleSpec
		want error
	}{
		{name: "instance", spec: instance, want: vmevidence.ErrInstance},
		{name: "group", spec: group, want: vmevidence.ErrReference},
	} {
		t.Run(tc.name, func(t *testing.T) {
			unsigned := unsignedSNPCoRIM(t, snpTriple(t, tc.spec))
			if n := bytes.Count(unsigned, oneByte); n != 1 {
				t.Fatalf("the CoRIM holds the selector %d times, want once", n)
			}
			c := collateralFor(t, f)
			c.corims["snp-guest"] = signedUnchecked(t, refSignerKey, bytes.Replace(unsigned, oneByte, empty, 1))
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, tc.want) || got != nil {
				t.Fatalf("AppraiseSNP = %+v, %v, want %v", got, err, tc.want)
			}
		})
	}
}

// A triple whose model names no product is refused with the model it must
// use, whether or not it states a TCB minimum.
func TestAppraiseSNP_NamesTheProductModelInTheRefusal(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	minSVN := uint64(lowMinSVN)
	for _, tc := range []struct {
		name   string
		minSVN *uint64
	}{
		{name: "without a minimum"},
		{name: "with a minimum", minSVN: &minSVN},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := collateralFor(t, f)
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpTriple(t, tripleSpec{
				model: vmevidence.SNPReferenceModel, digest: measurement(), minSVN: tc.minSVN,
			}))
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), testBinding(), snpReference())
			if !errors.Is(err, vmevidence.ErrReference) || got != nil {
				t.Fatalf("AppraiseSNP = %+v, %v, want ErrReference", got, err)
			}
			if !strings.Contains(err.Error(), "SEV-SNP/Milan") {
				t.Errorf("the refusal does not name the model SEV-SNP/Milan: %v", err)
			}
		})
	}
}

// The result never hands a caller the trust store's root: the verified
// chain stays private to the appraisal, and the one certificate it exposes
// is the evidence's signing leaf.
func TestResult_ExposesNoTrustStoreCertificate(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	got, err := v.AppraiseSNP(context.Background(), collateralFor(t, f), snpReportWith(t, f, boundData(t), withHostData), f.chain(), testBinding(), snpReference())
	if err != nil {
		t.Fatalf("AppraiseSNP: %v", err)
	}
	certType := reflect.TypeOf((*x509.Certificate)(nil))
	rt := reflect.TypeOf(*got.Result)
	for i := range rt.NumField() {
		field := rt.Field(i)
		if !field.IsExported() {
			continue
		}
		if field.Type.Kind() == reflect.Slice && field.Type.Elem() == certType {
			t.Errorf("Result.%s exposes a certificate chain", field.Name)
		}
	}
	if got.Result.Leaf == nil || got.Result.Leaf.Equal(f.ark) || got.Result.Leaf.Equal(f.ask) {
		t.Errorf("Result.Leaf is not the report's signing leaf")
	}
}

func TestAppraiseSNP_Refuses(t *testing.T) {
	f := newSNPFixture(t, defaultLeaf())
	v := snpVerifier(t, f)
	otherNonce := bytes.Repeat([]byte{0xEE}, 32)

	cases := []struct {
		name    string
		nonce   []byte // the report's REPORT_DATA; boundData when nil
		binding func(b *vmevidence.SNPBinding)
		coll    func(c *fakeCollateral)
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
			b.Challenge = otherBindingNonce
		}, want: vmevidence.ErrNonceMismatch},
		{name: "another domain", binding: func(b *vmevidence.SNPBinding) {
			b.Domain = vmevidence.BindingDomainVTPM
		}, want: vmevidence.ErrNonceMismatch},
		{name: "another binding hash", binding: func(b *vmevidence.SNPBinding) {
			b.Hash = types.HashSHA384
		}, want: vmevidence.ErrNonceMismatch},
		{name: "another suite offer", binding: func(b *vmevidence.SNPBinding) {
			b.Suites = append(b.Suites, "X25519")
		}, want: vmevidence.ErrNonceMismatch},
		// A nonce-only REPORT_DATA, as Verify accepts, binds no key.
		{name: "nonce-only REPORT_DATA", nonce: testNonce, want: vmevidence.ErrNonceMismatch},
		{name: "no recipient key", binding: func(b *vmevidence.SNPBinding) {
			b.RecipientKey = nil
		}, want: vmevidence.ErrUnbound},
		{name: "short challenge", binding: func(b *vmevidence.SNPBinding) {
			b.Challenge = bindingNonce[:31]
		}, want: vmevidence.ErrUnbound},
		{name: "no domain", binding: func(b *vmevidence.SNPBinding) {
			b.Domain = ""
		}, want: vmevidence.ErrUnbound},
		{name: "unknown binding hash", binding: func(b *vmevidence.SNPBinding) {
			b.Hash = "SHA-1"
		}, want: vmevidence.ErrUnbound},
		{name: "SHA-256 binding hash", binding: func(b *vmevidence.SNPBinding) {
			b.Hash = types.HashSHA256
		}, want: vmevidence.ErrUnbound},
		{name: "empty suite name", binding: func(b *vmevidence.SNPBinding) {
			b.Suites = []string{""}
		}, want: vmevidence.ErrUnbound},
		{name: "unknown measurement", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpLaunch("Milan", swid.Sha384, bytes.Repeat([]byte{0x02}, 48)))
		}, want: vmevidence.ErrMeasurement},
		// The CoRIM stored under the name is what counts, not a value the
		// caller holds: an unapproved image is refused.
		{name: "reference values not stored", ref: func(ref *vmevidence.SNPReference) {
			ref.ReferenceValues = "other-guest"
		}, want: vmevidence.ErrReference},
		{name: "reference store error", coll: func(c *fakeCollateral) {
			c.refErr = errors.New("store down")
		}, want: vmevidence.ErrReference},
		{name: "reference signer withdrawn", coll: func(c *fakeCollateral) {
			c.signers = []crypto.PublicKey{&otherRecipientKey.PublicKey}
		}, want: vmevidence.ErrReferenceSigner},
		{name: "no reference signer", coll: func(c *fakeCollateral) {
			c.signers = nil
		}, want: vmevidence.ErrReferenceSigner},
		{name: "CoRIM signed by an unendorsed key", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, otherRecipientKey, snpLaunch("Milan", swid.Sha384, measurement()))
		}, want: vmevidence.ErrReferenceSigner},
		{name: "tampered CoRIM", coll: func(c *fakeCollateral) {
			signed := bytes.Clone(c.corims["snp-guest"])
			signed[len(signed)-1] ^= 1
			c.corims["snp-guest"] = signed
		}, want: vmevidence.ErrReferenceSigner},
		{name: "measurement under a digest algorithm the report does not state", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpLaunch("Milan", swid.Sha512, append(measurement(), make([]byte, 16)...)))
		}, want: vmevidence.ErrReference},
		{name: "measurement of another environment", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, launchIn("Intel", "TDX", refvalue.RegisterSNPMeasurement, swid.Sha384, measurement()))
		}, want: vmevidence.ErrReference},
		{name: "measurement in another register", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, launchIn(vmevidence.SNPReferenceVendor, vmevidence.SNPReferenceModel, refvalue.RegisterTDXMRTD, swid.Sha384, measurement()))
		}, want: vmevidence.ErrReference},
		{name: "measurement in a numbered register", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, launchInPCR(vmevidence.SNPReferenceVendor, vmevidence.SNPReferenceModel, 0, swid.Sha384, measurement()))
		}, want: vmevidence.ErrReference},
		{name: "measurement beside an unknown register name", coll: func(c *fakeCollateral) {
			unknown, err := comid.NewMeasurement("snp-measurment", comid.CCAPlatformConfigIDType)
			if err != nil {
				t.Fatal(err)
			}
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpLaunch("Milan", swid.Sha384, measurement()), launchMeasurement(vmevidence.SNPReferenceVendor, vmevidence.SNPReferenceModel, unknown, swid.Sha384, measurement()))
		}, want: vmevidence.ErrReference},
		{name: "other host data", ref: func(ref *vmevidence.SNPReference) {
			ref.HostData = bytes.Repeat([]byte{0x5A}, 32)
		}, want: vmevidence.ErrHostData},
		{name: "no reference values named", ref: func(ref *vmevidence.SNPReference) {
			ref.ReferenceValues = ""
		}, want: vmevidence.ErrReference},
		{name: "no TCB floor", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpTriple(t, tripleSpec{model: vmevidence.SNPProductModel("Milan"), digest: measurement()}))
		}, ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloors = nil
		}, want: vmevidence.ErrReference},
		{name: "zero TCB floor", ref: func(ref *vmevidence.SNPReference) {
			ref.TCBFloors = map[string]vmevidence.SNPTCB{"Milan": {}}
		}, want: vmevidence.ErrReference},
		{name: "no TCB floor for the chain's product", coll: func(c *fakeCollateral) {
			c.corims["snp-guest"] = signedSNPCoRIM(t, refSignerKey, snpTriple(t, tripleSpec{model: vmevidence.SNPProductModel("Milan"), digest: measurement()}))
		}, ref: func(ref *vmevidence.SNPReference) {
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
			c := collateralFor(t, f)
			if tc.coll != nil {
				tc.coll(&c)
			}
			got, err := v.AppraiseSNP(context.Background(), c, report, f.chain(), binding, ref)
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
	coll := collateralFor(t, f)
	report := snpReportWith(t, f, boundData(t), withHostData)
	if _, err := v.AppraiseSNP(context.Background(), coll, report, f.chain(), testBinding(), snpReference()); !errors.Is(err, vmevidence.ErrChain) {
		t.Fatalf("AppraiseSNP error = %v, want ErrChain", err)
	}
	report[0x90] ^= 1 // a signed byte: the measurement
	v = snpVerifier(t, f)
	if _, err := v.AppraiseSNP(context.Background(), coll, report, f.chain(), testBinding(), snpReference()); !errors.Is(err, vmevidence.ErrEvidenceSignature) {
		t.Fatalf("AppraiseSNP error = %v, want ErrEvidenceSignature", err)
	}
}
