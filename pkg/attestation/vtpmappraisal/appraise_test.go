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

package vtpmappraisal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"math/big"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	testVMID   = "vm-1"
	testRVName = "vm-golden"
)

// testTenant is the tenant newWorld stores under; a test may set it before
// newWorld and restore it on cleanup.
var testTenant = "acme"

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	// local-keygen-ok: stands in for a TPM-resident endorsement or attestation key.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func newAuthority(t *testing.T, name string, parent *appraisaltest.Authority) *appraisaltest.Authority {
	t.Helper()
	var (
		a   *appraisaltest.Authority
		err error
	)
	if parent == nil {
		a, err = appraisaltest.NewAuthority(name)
	} else {
		a, err = appraisaltest.NewIntermediateAuthority(parent, name)
	}
	if err != nil {
		t.Fatalf("authority %s: %v", name, err)
	}
	return a
}

// issue signs tmpl under parent for pub.
func issue(t *testing.T, parent *appraisaltest.Authority, pub crypto.PublicKey, tmpl *x509.Certificate) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	// local-keygen-ok: issues test EK and AK certificates carrying TCG and virtual TPM policies.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent.Certificate, pub, parent.Key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

// ekCert issues an EK certificate named cn under parent.
func ekCert(t *testing.T, parent *appraisaltest.Authority, pub crypto.PublicKey, cn string, virtual bool) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		Subject:            pkix.Name{CommonName: cn},
		KeyUsage:           x509.KeyUsageKeyEncipherment,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{evidence.OIDTCGKpEKCertificate},
	}
	if virtual {
		tmpl.Policies = []x509.OID{evidence.OIDVirtualTPMPolicy}
	}
	return issue(t, parent, pub, tmpl)
}

// akCert issues an AK certificate under parent whose permanent identifier
// is that of ek.
func akCert(t *testing.T, parent *appraisaltest.Authority, pub crypto.PublicKey, ek *x509.Certificate, virtual bool) *x509.Certificate {
	t.Helper()
	return akCertAssigned(t, parent, pub, ek, virtual, ca.OIDTCGOnEKPermIdSha256)
}

// akCertAssigned is akCert with the EK digest's permanentIdentifier under
// assigner; a nil assigner leaves it out.
func akCertAssigned(t *testing.T, parent *appraisaltest.Authority, pub crypto.PublicKey, ek *x509.Certificate, virtual bool, assigner asn1.ObjectIdentifier) *x509.Certificate {
	t.Helper()
	id, err := ca.EKCertificatePermanentIdentifier(ek)
	if err != nil {
		t.Fatalf("permanent identifier: %v", err)
	}
	value, err := ca.MarshalPermanentIdentifier(id, assigner)
	if err != nil {
		t.Fatalf("marshal permanent identifier: %v", err)
	}
	subject := pkix.Name{CommonName: "attestation key"}
	san, err := ca.BuildSubjectAltName(subject, nil, nil, nil, nil,
		[]ca.OtherName{{TypeID: ca.OIDPermanentIdentifier, Value: value}}, nil)
	if err != nil {
		t.Fatalf("subjectAltName: %v", err)
	}
	tmpl := &x509.Certificate{
		Subject:         subject,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		Policies:        []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
		ExtraExtensions: []pkix.Extension{san},
	}
	if virtual {
		tmpl.Policies = append(tmpl.Policies, evidence.OIDVirtualTPMPolicy)
	}
	return issue(t, parent, pub, tmpl)
}

func pcrMap(t *testing.T, ak *appraisaltest.AttestationKey, qualifying []byte, values map[uint32][]byte) *Quote {
	t.Helper()
	q, err := appraisaltest.SignQuote(ak, values, qualifying)
	if err != nil {
		t.Fatalf("sign quote: %v", err)
	}
	return toQuote(q.Attest, q.Signature, values)
}

func toQuote(attest, signature []byte, values map[uint32][]byte) *Quote {
	out := &Quote{Attest: attest, Signature: signature, PCRs: map[int][]byte{}}
	for i, v := range values {
		out.PCRs[int(i)] = v
	}
	return out
}

// signQuoteClock is appraisaltest.SignQuote with a chosen TPM clock.
func signQuoteClock(t *testing.T, ak *appraisaltest.AttestationKey, qualifying []byte, clock tpm2.TPMSClockInfo, values map[uint32][]byte) *Quote {
	t.Helper()
	indices := make([]uint32, 0, len(values))
	for idx := range values {
		indices = append(indices, idx)
	}
	sort.Slice(indices, func(i, j int) bool { return indices[i] < indices[j] })
	h := sha256.New()
	selection := make([]uint, 0, len(indices))
	for _, idx := range indices {
		h.Write(values[idx])
		selection = append(selection, uint(idx))
	}
	attest := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: []byte("ak")},
		ExtraData:       tpm2.TPM2BData{Buffer: qualifying},
		ClockInfo:       clock,
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(selection...),
			}}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: h.Sum(nil)},
		}),
	})
	signature, err := appraisaltest.SignAttest(ak, attest)
	if err != nil {
		t.Fatalf("sign attest: %v", err)
	}
	return toQuote(attest, signature, values)
}

// generations is a GenerationSource over a map.
type generations map[string]uint64

func (g generations) Generation(_ context.Context, vmID string) (uint64, bool, error) {
	n, ok := g[vmID]
	return n, ok, nil
}

// world is a host with a stored result, a VM with a vTPM on it, and the
// tenant's anchors and reference values.
type world struct {
	t   *testing.T
	ctx context.Context
	now time.Time

	manufacturer, endorsementRoot, intermediate, akCA, otherIssuer *appraisaltest.Authority

	hostEKKey, vtpmEKKey *ecdsa.PrivateKey
	hostAK, otherHostAK  *appraisaltest.AttestationKey
	vtpmAK               *appraisaltest.AttestationKey
	quotes               *appraisal.Appraiser

	// The stored host result: recorded under recordTenant for the host
	// AK certificate when the appraisal runs, unless noRecord.
	record       appraisal.AttestationResult
	recordClock  appraisal.QuoteClock
	recordTenant string
	// quoteResults is the store the vTPM quote appraiser keeps its
	// results in.
	quoteResults *appraisal.Results
	noRecord     bool

	vmPCRs map[uint32][]byte
	ev     *Evidence
	app    *Appraiser

	// resultKey signs the vm layer result.
	resultKey *ecdsa.PrivateKey
}

func passing(names ...string) []appraisal.AppraisalCheck {
	out := make([]appraisal.AppraisalCheck, 0, len(names))
	for _, n := range names {
		out = append(out, appraisal.AppraisalCheck{Name: n, Outcome: appraisal.AppraisalPass})
	}
	return out
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), now: time.Now().UTC().Truncate(time.Second), recordTenant: testTenant}
	w.manufacturer = newAuthority(t, "TPM manufacturer root", nil)
	w.endorsementRoot = newAuthority(t, "endorsement root", nil)
	w.intermediate = newAuthority(t, "endorsement intermediate", w.endorsementRoot)
	w.akCA = newAuthority(t, "AK CA", nil)
	w.otherIssuer = newAuthority(t, "other EK issuer", nil)
	rvCA := newAuthority(t, "reference value CA", nil)

	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if w.quoteResults, err = appraisal.NewResults(appraisaltest.NewMemoryStore()); err != nil {
		t.Fatalf("quote results: %v", err)
	}
	if w.quotes, err = appraisal.NewAppraiser(store, appraisal.WithResults(w.quoteResults)); err != nil {
		t.Fatalf("appraiser: %v", err)
	}
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "tpm-manufacturer", Kind: appraisal.EndorsementEKRoot, CertificatePEM: w.manufacturer.CertificatePEM()},
		{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()},
		{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()},
	} {
		if _, err := w.quotes.PutEndorsement(w.ctx, testTenant, &e); err != nil {
			t.Fatalf("endorse %s: %v", e.Name, err)
		}
	}
	signerCert, signerKey, err := appraisaltest.SignerUnder(rvCA)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	w.vmPCRs = appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(w.vmPCRs, signerKey, []*x509.Certificate{signerCert})
	if err != nil {
		t.Fatalf("sign CoRIM: %v", err)
	}
	if _, err := w.quotes.PutReferenceValues(w.ctx, testTenant, &appraisal.PutReferenceValuesRequest{Name: testRVName, SignedCoRIM: corim}); err != nil {
		t.Fatalf("reference values: %v", err)
	}

	// The host: an EK under the manufacturer root and an AK of that EK.
	w.hostEKKey = newKey(t)
	hostEK := ekCert(t, w.manufacturer, &w.hostEKKey.PublicKey, "host endorsement key", false)
	hostAKKey := newKey(t)
	w.hostAK = &appraisaltest.AttestationKey{Key: hostAKKey, Certificate: akCert(t, w.akCA, &hostAKKey.PublicKey, hostEK, false)}
	otherKey := newKey(t)
	w.otherHostAK = &appraisaltest.AttestationKey{Key: otherKey, Certificate: akCert(t, w.akCA, &otherKey.PublicKey, hostEK, false)}

	// The vTPM: an EK under the endorsement intermediate naming the host
	// EK, and an AK of that EK.
	w.vtpmEKKey = newKey(t)
	vtpmEK := ekCert(t, w.intermediate, &w.vtpmEKKey.PublicKey, w.vtpmSubject(testVMID, &w.hostEKKey.PublicKey), true)
	vtpmAKKey := newKey(t)
	w.vtpmAK = &appraisaltest.AttestationKey{Key: vtpmAKKey, Certificate: akCert(t, w.akCA, &vtpmAKKey.PublicKey, vtpmEK, true)}

	w.record = appraisal.AttestationResult{
		ID:       "host-appraisal-1",
		Verified: true,
		Checks: passing(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckQuote,
			appraisal.AppraisalCheckEventLog, appraisal.AppraisalCheckBaseline),
		ReferenceValues: "host-golden",
		AppraisedAt:     w.now.Add(-time.Minute),
	}
	// appraisaltest.SignQuote stamps TPM clock 1, reset 0, restart 0.
	w.recordClock = appraisal.QuoteClock{Clock: 1}

	nonce := []byte("0123456789abcdef0123456789abcdef")
	params := keyrelease.Params{BindingHash: "SHA-512", Suites: []keyrelease.Suite{keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM}}
	w.ev = &Evidence{
		Tenant:            testTenant,
		HostAKCertificate: w.hostAK.Certificate,
		HostEKCertificate: hostEK,
		VTPMEKCertificate: vtpmEK,
		VTPMEKChain:       []*x509.Certificate{w.intermediate.Certificate},
		VTPMAKCertificate: w.vtpmAK.Certificate,
		Quote:             pcrMap(t, w.vtpmAK, nonce, w.vmPCRs),
		Nonce:             nonce,
		Params:            params,
		ReferenceValues:   testRVName,
	}
	w.ev.Binding = w.bindingBy(w.hostAK)
	w.resultKey = newKey(t)
	issuer, err := results.NewIssuer("xkms-verifier", w.resultKey, cryptoagility.Name(types.SigECDSAWithSHA256),
		results.WithIssuerClock(func() time.Time { return w.now }))
	if err != nil {
		t.Fatalf("result issuer: %v", err)
	}
	w.app = &Appraiser{
		Issuer:                  issuer,
		Quotes:                  w.quotes,
		EndorsementIntermediate: w.intermediate.Certificate,
		Generations:             generations{testVMID: 3},
		Now:                     func() time.Time { return w.now },
	}
	return w
}

func (w *world) vtpmSubject(vmID string, hostEK crypto.PublicKey) string {
	w.t.Helper()
	digest, err := evidence.HostEKDigest(hostEK)
	if err != nil {
		w.t.Fatalf("host EK digest: %v", err)
	}
	return evidence.VirtualTPMSubject(vmID, digest)
}

// bindingQualifying is the qualifying data of a host's binding quote of the
// vTPM attestation key vtpmAK over nonce with the evidence parameters, in a
// SHA-256 bank: keyrelease.VTPMQuoteQualifyingData over
// keyrelease.VTPMBindingDigest.
func (w *world) bindingQualifying(nonce []byte, vtpmAK crypto.PublicKey) []byte {
	w.t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(vtpmAK)
	if err != nil {
		w.t.Fatalf("encode vTPM attestation key: %v", err)
	}
	digest, err := keyrelease.VTPMBindingDigest(w.ev.Params, nonce, spki)
	if err != nil {
		w.t.Fatalf("binding digest: %v", err)
	}
	qualifying, err := keyrelease.VTPMQuoteQualifyingData(digest, crypto.SHA256)
	if err != nil {
		w.t.Fatalf("binding qualifying data: %v", err)
	}
	return qualifying
}

// bindingBy is ak's binding quote of the vTPM AK over the evidence nonce.
func (w *world) bindingBy(ak *appraisaltest.AttestationKey) *Quote {
	w.t.Helper()
	return pcrMap(w.t, ak, w.bindingQualifying(w.ev.Nonce, &w.vtpmAK.Key.PublicKey), appraisaltest.PCRValues(0, 7))
}

// setVTPMEK replaces the vTPM EK certificate with one issued under parent.
func (w *world) setVTPMEK(parent *appraisaltest.Authority, cn string, virtual bool) {
	w.ev.VTPMEKCertificate = ekCert(w.t, parent, &w.vtpmEKKey.PublicKey, cn, virtual)
}

func (w *world) appraise() (*Result, error) {
	w.t.Helper()
	res, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		w.t.Fatalf("results: %v", err)
	}
	if !w.noRecord {
		rec := w.record
		if err := res.Record(w.ctx, w.recordTenant, w.hostAK.Certificate.Raw, &rec, w.recordClock); err != nil {
			w.t.Fatalf("record host result: %v", err)
		}
	}
	w.app.Results = res
	return w.app.Appraise(w.ctx, w.ev)
}

func (w *world) refused(want error) {
	w.t.Helper()
	r, err := w.appraise()
	if !errors.Is(err, want) {
		w.t.Fatalf("err = %v, want %v", err, want)
	}
	if r != nil {
		w.t.Fatalf("refused appraisal returned a result: %+v", r)
	}
}

func TestAppraise_AffirmsInApprovedNames(t *testing.T) {
	w := newWorld(t)
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.RootClass != claims.RootVirtual || r.Boundary != claims.BoundaryHypervisor || r.HostClass != claims.HostClassNone {
		t.Fatalf("root.class %q vtpm.boundary %q host.class %q, want virtual, hypervisor, none", r.RootClass, r.Boundary, r.HostClass)
	}
	if !r.RootClass.Valid() || !claims.ValidVTPMBoundary(r.Boundary) || !claims.ValidHostClass(r.HostClass) {
		t.Fatalf("result names are not approved: %+v", r)
	}
	if r.Status != results.TierAffirming || r.HostResult != results.TierAffirming {
		t.Fatalf("status %q host.result %q, want affirming", r.Status, r.HostResult)
	}
	if r.Tenant != testTenant || r.VMID != testVMID || r.Generation != 3 || !r.AppraisedAt.Equal(w.now) {
		t.Fatalf("result = %+v", r)
	}
	if r.HostSubject != appraisal.AttestationSubject(w.hostAK.Certificate.Raw) || !r.HostAppraisedAt.Equal(w.record.AppraisedAt) {
		t.Fatalf("result is not linked to the host result: %+v", r)
	}
	signed, err := results.Verify(r.Token, &w.resultKey.PublicKey, cryptoagility.Name(types.SigECDSAWithSHA256), w.now)
	if err != nil {
		t.Fatalf("vm result token: %v", err)
	}
	if signed.Layer != results.LayerVM || signed.ID != r.ID || !strings.HasSuffix(r.ID, ".vm") {
		t.Fatalf("vm result layer %q jti %q (result %q), want vm layer under the appraisal identifier", signed.Layer, signed.ID, r.ID)
	}
	if signed.Basis.HostAppraisal != w.record.ID || signed.HostResult != results.TierAffirming || signed.RootClass != claims.RootVirtual {
		t.Fatalf("vm result basis %+v host.result %q root.class %q", signed.Basis, signed.HostResult, signed.RootClass)
	}
	if signed.TrustVector.Hardware != results.ValueAffirming {
		t.Fatalf("vm hardware claim %d, want the host's tier", signed.TrustVector.Hardware)
	}
}

// The empty tenant is the system tenant: the vm result is signed and
// returned under the same tenant name as its sibling hardware result.
func TestAppraise_EmptyTenantSignedAsSystemTenant(t *testing.T) {
	old := testTenant
	testTenant = scope.SystemTenant
	t.Cleanup(func() { testTenant = old })
	w := newWorld(t)
	w.ev.Tenant = ""
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.Tenant != scope.SystemTenant {
		t.Fatalf("result tenant %q, want %q", r.Tenant, scope.SystemTenant)
	}
	signed, err := results.Verify(r.Token, &w.resultKey.PublicKey, cryptoagility.Name(types.SigECDSAWithSHA256), w.now)
	if err != nil {
		t.Fatalf("vm result token: %v", err)
	}
	if signed.Tenant != scope.SystemTenant {
		t.Fatalf("vm result tenant %q, want %q", signed.Tenant, scope.SystemTenant)
	}
}

// The stored appraisal of the vTPM quote carries the signed vm result, so
// Get under the appraisal identifier returns it beside the hardware layer.
func TestAppraise_StoredAppraisalCarriesVMResult(t *testing.T) {
	w := newWorld(t)
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	stored, found, err := w.quoteResults.Get(w.ctx, testTenant, strings.TrimSuffix(r.ID, ".vm"))
	if err != nil || !found {
		t.Fatalf("stored appraisal: found %v err %v", found, err)
	}
	for _, token := range stored.Results {
		if token == r.Token {
			return
		}
	}
	t.Fatalf("stored appraisal %q has %d results, none the signed vm result", stored.ID, len(stored.Results))
}

func TestAppraise_NoIssuerRefused(t *testing.T) {
	w := newWorld(t)
	w.app.Issuer = nil
	w.refused(ErrAppraiserConfig)
}

func TestAppraise_NoVTPMEKRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.VTPMEKCertificate = nil
	w.refused(ErrVTPMEKMissing)
}

func TestAppraise_EKFromAnotherIssuerRefused(t *testing.T) {
	w := newWorld(t)
	w.setVTPMEK(w.otherIssuer, w.ev.VTPMEKCertificate.Subject.CommonName, true)
	w.refused(ErrVTPMEKIssuer)
}

func TestAppraise_EKFromManufacturerRootRefused(t *testing.T) {
	w := newWorld(t)
	w.setVTPMEK(w.manufacturer, w.ev.VTPMEKCertificate.Subject.CommonName, true)
	w.refused(ErrVTPMEKManufacturerRooted)
}

func TestAppraise_EKWithoutVirtualOIDRefused(t *testing.T) {
	w := newWorld(t)
	w.setVTPMEK(w.intermediate, w.ev.VTPMEKCertificate.Subject.CommonName, false)
	w.refused(ErrVTPMEKNotVirtual)
}

func TestAppraise_EKNamesAnotherHostRefused(t *testing.T) {
	w := newWorld(t)
	w.setVTPMEK(w.intermediate, w.vtpmSubject(testVMID, &newKey(t).PublicKey), true)
	w.refused(ErrVTPMEKOtherHost)
}

func TestAppraise_EKSubjectMalformedRefused(t *testing.T) {
	w := newWorld(t)
	w.setVTPMEK(w.intermediate, "virtual TPM of vm-1", true)
	w.refused(ErrVTPMEKSubject)
}

func TestAppraise_NoVTPMAKCertificateRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.VTPMAKCertificate = nil
	w.refused(ErrVTPMAKMissing)
}

func TestAppraise_AKWithoutVirtualOIDRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.VTPMAKCertificate = akCert(t, w.akCA, &w.vtpmAK.Key.PublicKey, w.ev.VTPMEKCertificate, false)
	w.refused(ErrVTPMAKNotVirtual)
}

func TestAppraise_AKOfAnotherEKRefused(t *testing.T) {
	w := newWorld(t)
	other := ekCert(t, w.intermediate, &newKey(t).PublicKey, w.ev.VTPMEKCertificate.Subject.CommonName, true)
	w.ev.VTPMAKCertificate = akCert(t, w.akCA, &w.vtpmAK.Key.PublicKey, other, true)
	w.refused(ErrVTPMAKNotOfEK)
}

func TestAppraise_NoGenerationSourceRefused(t *testing.T) {
	w := newWorld(t)
	w.app.Generations = nil
	w.refused(ErrGenerationSourceMissing)
}

func TestAppraise_GenerationUnknownForVMRefused(t *testing.T) {
	w := newWorld(t)
	w.app.Generations = generations{"vm-2": 3}
	w.refused(ErrGenerationUnknown)
}

// An unknown generation never masks the VM quote's or the reference
// values' refusal: the generation is read only once both pass.
func TestAppraise_QuoteRefusalBeforeGenerationUnknown(t *testing.T) {
	for _, source := range []struct {
		name        string
		generations GenerationSource
	}{
		{"generation unknown", generations{"vm-2": 3}},
		{"no generation source", nil},
	} {
		t.Run(source.name+"/vm quote", func(t *testing.T) {
			w := newWorld(t)
			w.app.Generations = source.generations
			values := appraisaltest.PCRValues(0, 4, 7)
			values[4] = make([]byte, sha256.Size)
			w.ev.Quote = pcrMap(t, w.vtpmAK, w.ev.Nonce, values)
			w.refused(ErrVMRegisterNotInReferenceValues)
		})
		t.Run(source.name+"/reference values", func(t *testing.T) {
			w := newWorld(t)
			w.app.Generations = source.generations
			w.ev.ReferenceValues = "not-stored"
			w.refused(ErrReferenceValuesMissing)
		})
		t.Run(source.name+"/no reference values", func(t *testing.T) {
			w := newWorld(t)
			w.app.Generations = source.generations
			w.ev.ReferenceValues = ""
			w.refused(ErrReferenceValuesMissing)
		})
		t.Run(source.name+"/no quote", func(t *testing.T) {
			w := newWorld(t)
			w.app.Generations = source.generations
			w.ev.Quote = nil
			w.refused(ErrVMQuoteRefused)
		})
	}
}

func TestAppraise_VMRegisterNotInReferenceValuesRefused(t *testing.T) {
	w := newWorld(t)
	values := appraisaltest.PCRValues(0, 4, 7)
	values[4] = make([]byte, sha256.Size)
	w.ev.Quote = pcrMap(t, w.vtpmAK, w.ev.Nonce, values)
	w.refused(ErrVMRegisterNotInReferenceValues)
}

func TestAppraise_NoReferenceValuesNamedRefused(t *testing.T) {
	for _, name := range []string{"", "not-stored"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.ev.ReferenceValues = name
			w.refused(ErrReferenceValuesMissing)
		})
	}
}

func TestAppraise_ResultOfHostAWithQuoteOfHostBRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.Binding = w.bindingBy(w.otherHostAK)
	w.refused(ErrBindingQuoteRefused)
}

func TestAppraise_NoStoredHostResultRefused(t *testing.T) {
	w := newWorld(t)
	w.noRecord = true
	w.refused(ErrHostResultMissing)
}

func TestAppraise_HostResultOfAnotherTenantRefused(t *testing.T) {
	w := newWorld(t)
	w.recordTenant = "other"
	w.refused(ErrHostResultMissing)
}

func TestAppraise_HostResultWithoutBootChecksRefused(t *testing.T) {
	w := newWorld(t)
	w.record.Checks = passing(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckQuote, appraisal.AppraisalCheckEventLog)
	w.refused(ErrHostBootCheckMissing)
}

// A skipped, absent or missing host event-log check never yields a signed vm
// result: the host's step 1 includes its event log.
func TestAppraise_HostEventLogNotPassedRefused(t *testing.T) {
	for _, outcome := range []appraisal.AppraisalOutcome{appraisal.AppraisalSkipped, appraisal.AppraisalAbsent, ""} {
		t.Run("event log "+string(outcome), func(t *testing.T) {
			w := newWorld(t)
			checks := passing(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckQuote, appraisal.AppraisalCheckBaseline)
			if outcome != "" {
				checks = append(checks, appraisal.AppraisalCheck{Name: appraisal.AppraisalCheckEventLog, Outcome: outcome})
			}
			w.record.Checks = checks
			w.refused(ErrHostEventLogCheckMissing)
		})
	}
}

func TestAppraise_HostResultWithoutAKCheckRefused(t *testing.T) {
	w := newWorld(t)
	w.record.Checks = passing(appraisal.AppraisalCheckQuote, appraisal.AppraisalCheckBaseline)
	w.refused(ErrHostAKCheckMissing)
}

func TestAppraise_HostNotVerifiedRefused(t *testing.T) {
	w := newWorld(t)
	w.record.Verified = false
	w.refused(ErrHostNotVerified)
}

func TestAppraise_HostResultTooOldRefused(t *testing.T) {
	w := newWorld(t)
	w.record.AppraisedAt = w.now.Add(-DefaultMaxHostResultAge - time.Second)
	w.refused(ErrHostResultTooOld)
}

func TestAppraise_HostRestartedSinceItsResultRefused(t *testing.T) {
	w := newWorld(t)
	digest := w.bindingQualifying(w.ev.Nonce, &w.vtpmAK.Key.PublicKey)
	w.ev.Binding = signQuoteClock(t, w.hostAK, digest, tpm2.TPMSClockInfo{Clock: 2, RestartCount: 1, Safe: true}, appraisaltest.PCRValues(0, 7))
	w.refused(ErrHostRestarted)
}

func TestAppraise_BindingQuoteOlderThanResultRefused(t *testing.T) {
	w := newWorld(t)
	w.recordClock = appraisal.QuoteClock{Clock: 100}
	w.refused(ErrBindingQuoteStale)
}

func TestAppraise_HostIsItselfVirtualRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.HostEKCertificate = ekCert(t, w.manufacturer, &w.hostEKKey.PublicKey, "host endorsement key", true)
	w.hostAK.Certificate = akCert(t, w.akCA, &w.hostAK.Key.PublicKey, w.ev.HostEKCertificate, false)
	w.ev.HostAKCertificate = w.hostAK.Certificate
	w.refused(ErrHostIsVirtual)
}

// A host AK certificate carrying the virtual TPM policy is a vTPM AK,
// whatever EK it names, and never vouches as the host.
func TestAppraise_HostAKIsVirtualRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.HostAKCertificate = akCert(t, w.akCA, &w.hostAK.Key.PublicKey, w.ev.HostEKCertificate, true)
	w.refused(ErrHostIsVirtual)
}

// A host appraisal classed virtual is the appraisal of a vTPM and
// never vouches as the host.
func TestAppraise_HostResultClassedVirtualRefused(t *testing.T) {
	w := newWorld(t)
	w.record.RootClass = claims.RootVirtual
	w.refused(ErrHostIsVirtual)
}

func TestAppraise_HostEKNotOfHostAKRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.HostEKCertificate = ekCert(t, w.manufacturer, &w.hostEKKey.PublicKey, "host endorsement key", false)
	w.refused(ErrHostEKNotOfHostAK)
}

func TestAppraise_BindingHashSHA1Refused(t *testing.T) {
	w := newWorld(t)
	w.ev.Params.BindingHash = "SHA-1"
	w.refused(ErrBindingHash)
}

// The permanent identifier the appraisal compares is the one pkg/ca
// derives for the AK certificate's issuer.
func TestOfEKNeedsTheTCGAssigner(t *testing.T) {
	w := newWorld(t)
	if err := ofEK(w.ev.VTPMAKCertificate, w.ev.VTPMEKCertificate, ErrVTPMAKNotOfEK); err != nil {
		t.Fatalf("ofEK of the vTPM AK: %v", err)
	}
	if err := ofEK(w.manufacturer.Certificate, w.ev.VTPMEKCertificate, ErrVTPMAKNotOfEK); !errors.Is(err, ErrVTPMAKNotOfEK) {
		t.Fatalf("a certificate without a permanent identifier: err = %v, want %v", err, ErrVTPMAKNotOfEK)
	}
}

// otherAssigner is an assigner that is not tcg-on-ekPermIdSha256.
var otherAssigner = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}

// The vTPM AK names the vTPM EK only under the TCG assigner: the EK
// digest under another assigner, or under none, is refused as the quote
// classifier refuses it.
func TestAppraise_VTPMAKAssignerRefused(t *testing.T) {
	for name, assigner := range map[string]asn1.ObjectIdentifier{"other assigner": otherAssigner, "no assigner": nil} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.ev.VTPMAKCertificate = akCertAssigned(t, w.akCA, &w.vtpmAK.Key.PublicKey, w.ev.VTPMEKCertificate, true, assigner)
			w.refused(ErrVTPMAKNotOfEK)
		})
	}
}

// The host AK names the host EK only under the TCG assigner.
func TestAppraise_HostAKAssignerRefused(t *testing.T) {
	for name, assigner := range map[string]asn1.ObjectIdentifier{"other assigner": otherAssigner, "no assigner": nil} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.hostAK.Certificate = akCertAssigned(t, w.akCA, &w.hostAK.Key.PublicKey, w.ev.HostEKCertificate, false, assigner)
			w.ev.HostAKCertificate = w.hostAK.Certificate
			w.refused(ErrHostEKNotOfHostAK)
		})
	}
}

func TestAppraise_NilEvidenceRefused(t *testing.T) {
	w := newWorld(t)
	w.ev = nil
	w.refused(ErrHostResultMissing)
}

func TestAppraise_UnconfiguredRefused(t *testing.T) {
	w := newWorld(t)
	w.app.EndorsementIntermediate = nil
	w.refused(ErrAppraiserConfig)
}

// A quote appraiser that keeps no results is refused before any step: a
// signed vm result is never returned under an identifier with no stored
// appraisal behind it.
func TestAppraise_QuotesWithoutResultStoreRefused(t *testing.T) {
	w := newWorld(t)
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	if w.app.Quotes, err = appraisal.NewAppraiser(store); err != nil {
		t.Fatalf("appraiser: %v", err)
	}
	w.refused(ErrAppraiserConfig)
}

// pemChain is used by the appraiser to hand the vTPM AK to the quote
// appraisal; it encodes the leaf first.
func TestPEMChainLeafFirst(t *testing.T) {
	w := newWorld(t)
	rest := pemChain(w.vtpmAK.Certificate, []*x509.Certificate{w.akCA.Certificate})
	for _, want := range []*x509.Certificate{w.vtpmAK.Certificate, w.akCA.Certificate} {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil || string(block.Bytes) != string(want.Raw) {
			t.Fatalf("chain block does not match")
		}
	}
}
