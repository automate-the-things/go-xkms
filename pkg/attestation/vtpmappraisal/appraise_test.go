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
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	testTenant = "acme"
	testVMID   = "vm-1"
	testRVName = "vm-golden"
)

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
	return akCertAssignedBy(t, parent, pub, ek, virtual, ca.OIDTCGOnEKPermIdSha256)
}

// akCertAssignedBy issues an AK certificate under parent whose permanent
// identifier carries ek's value under the given assigner.
func akCertAssignedBy(t *testing.T, parent *appraisaltest.Authority, pub crypto.PublicKey, ek *x509.Certificate, virtual bool, assigner asn1.ObjectIdentifier) *x509.Certificate {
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

// generations is a GenerationSource over a map keyed by the whole VM name.
type generations map[VMRef]uint64

func (g generations) Generation(_ context.Context, vm VMRef) (uint64, bool, error) {
	n, ok := g[vm]
	return n, ok, nil
}

// vmRef names the VM vmID on the host whose EK key is hostEK, in the
// world's tenant.
func (w *world) vmRef(vmID string, hostEK crypto.PublicKey) VMRef {
	w.t.Helper()
	digest, err := evidence.HostEKDigest(hostEK)
	if err != nil {
		w.t.Fatalf("host EK digest: %v", err)
	}
	return VMRef{Tenant: scope.TenantName(w.recordTenant), HostEKDigest: digest, VMID: vmID}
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
	store                *appraisal.Store
	quotes               *appraisal.Appraiser

	// The stored host result: recorded under recordTenant for the host
	// AK certificate when the appraisal runs, unless noRecord.
	record       appraisal.AttestationResult
	recordClock  appraisal.QuoteClock
	recordTenant string
	noRecord     bool

	vmPCRs map[uint32][]byte
	ev     *Evidence
	app    *Appraiser

	// resultKey signs the vm layer result.
	resultKey *ecdsa.PrivateKey

	// results is the store the last appraise call used.
	results *appraisal.Results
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
	return newWorldIn(t, testTenant)
}

// newWorldIn is newWorld with the endorsements, reference values, host
// result and evidence under tenant.
func newWorldIn(t *testing.T, tenant string) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), now: time.Now().UTC().Truncate(time.Second), recordTenant: tenant}
	w.manufacturer = newAuthority(t, "TPM manufacturer root", nil)
	w.endorsementRoot = newAuthority(t, "endorsement root", nil)
	w.intermediate = newAuthority(t, "endorsement intermediate", w.endorsementRoot)
	w.akCA = newAuthority(t, "AK CA", nil)
	w.otherIssuer = newAuthority(t, "other EK issuer", nil)
	rvCA := newAuthority(t, "reference value CA", nil)

	var err error
	if w.store, err = appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()}); err != nil {
		t.Fatalf("store: %v", err)
	}
	if w.quotes, err = appraisal.NewAppraiser(w.store); err != nil {
		t.Fatalf("appraiser: %v", err)
	}
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "tpm-manufacturer", Kind: appraisal.EndorsementEKRoot, CertificatePEM: w.manufacturer.CertificatePEM()},
		{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()},
		{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: rvCA.CertificatePEM()},
	} {
		if _, err := w.quotes.PutEndorsement(w.ctx, tenant, &e); err != nil {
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
	if _, err := w.quotes.PutReferenceValues(w.ctx, tenant, &appraisal.PutReferenceValuesRequest{Name: testRVName, SignedCoRIM: corim}); err != nil {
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
		ID:            "host-appraisal-1",
		FormatVersion: appraisal.ResultFormatVersion,
		Verified:      true,
		Checks: passing(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckQuote,
			appraisal.AppraisalCheckEventLog, appraisal.AppraisalCheckBaseline),
		ReferenceValues: "host-golden",
		RootClass:       claims.RootHardwareRooted,
		AppraisedAt:     w.now.Add(-time.Minute),
	}
	// appraisaltest.SignQuote stamps TPM clock 1, reset 0, restart 0.
	w.recordClock = appraisal.QuoteClock{Clock: 1}

	nonce := []byte("0123456789abcdef0123456789abcdef")
	params := keyrelease.Params{BindingHash: "SHA-512", Suites: []keyrelease.Suite{keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM}}
	w.ev = &Evidence{
		Tenant:            tenant,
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
		Generations:             generations{w.vmRef(testVMID, &w.hostEKKey.PublicKey): 3},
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
	w.results = res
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

// appraisesNothing makes a fixture's entry one that carries evidence.
var appraisesNothing = format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
	return nil, errors.New("the fixture appraises nothing")
})

// A stored endorsement anchors the host's certificates only while a format
// registered with the quote appraiser uses its kind.
func TestAppraise_StoredRootNeedsARegisteredFormat(t *testing.T) {
	ek, ak := string(appraisal.EndorsementEKRoot), string(appraisal.EndorsementAKRoot)
	for _, tt := range []struct {
		name     string
		purposes []string
		want     error
	}{
		{name: "both kinds", purposes: []string{ak, ek}},
		{name: "no ek-root", purposes: []string{ak}, want: ErrHostEKRefused},
		{name: "no ak-root", purposes: []string{ek}, want: ErrHostAKRefused},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			reg := format.NewRegistry()
			if err := reg.Register(format.Entry{
				Name: "test-tpm", Class: appraisal.PlatformClassTPM, RootPurposes: tt.purposes,
				Claims:   map[string]claims.Class{"key_origin": claims.ClassVerified},
				Verifier: appraisesNothing,
			}); err != nil {
				t.Fatalf("register: %v", err)
			}
			quotes, err := appraisal.NewAppraiser(w.store, appraisal.WithFormats(reg))
			if err != nil {
				t.Fatalf("appraiser: %v", err)
			}
			w.app.Quotes = quotes
			if tt.want != nil {
				w.refused(tt.want)
				return
			}
			if _, err := w.appraise(); err != nil {
				t.Fatalf("appraise: %v", err)
			}
		})
	}
}

// The host's certificates are TPM evidence: an ek-root that only a format of
// another class, or a TPM log, declares anchors no host EK certificate, though
// the tenant stored the root.
func TestAppraise_AnotherClassAnchorsNoHostEK(t *testing.T) {
	ek, ak := string(appraisal.EndorsementEKRoot), string(appraisal.EndorsementAKRoot)
	produced := map[string]claims.Class{"key_origin": claims.ClassVerified}
	for _, tt := range []struct {
		name  string
		other format.Entry
	}{
		{"another class", format.Entry{Name: "test-tee", Class: "test-tee", RootPurposes: []string{ek}, Claims: produced, Verifier: appraisesNothing}},
		{"the launch log", appraisal.LaunchLogEntry()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			reg := format.NewRegistry()
			for _, e := range []format.Entry{
				{Name: "test-tpm", Class: appraisal.PlatformClassTPM, RootPurposes: []string{ak}, Claims: produced, Verifier: appraisesNothing},
				tt.other,
			} {
				if err := reg.Register(e); err != nil {
					t.Fatalf("register: %v", err)
				}
			}
			quotes, err := appraisal.NewAppraiser(w.store, appraisal.WithFormats(reg))
			if err != nil {
				t.Fatalf("appraiser: %v", err)
			}
			w.app.Quotes = quotes
			w.refused(ErrHostEKRefused)
		})
	}
}

// A registry without a TPM format anchors no host certificate, so the host
// steps refuse. The registered format is of another class and declares both
// roots.
func TestAppraise_NoTPMFormatAnchorsNoHost(t *testing.T) {
	w := newWorld(t)
	reg := format.NewRegistry()
	if err := reg.Register(format.Entry{
		Name: "tpm-like-tee", Class: "test-tee",
		RootPurposes: []string{string(appraisal.EndorsementAKRoot), string(appraisal.EndorsementEKRoot)},
		Claims:       map[string]claims.Class{"key_origin": claims.ClassVerified},
		Verifier:     appraisesNothing,
	}); err != nil {
		t.Fatalf("register: %v", err)
	}
	quotes, err := appraisal.NewAppraiser(w.store, appraisal.WithFormats(reg))
	if err != nil {
		t.Fatalf("appraiser: %v", err)
	}
	w.app.Quotes = quotes
	w.refused(ErrHostEKRefused)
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

// A stored host result whose own tier is warning, here one with no
// established root class, refuses the appraisal at the host step: no vm
// layer is signed or kept on a host that does not affirm.
func TestAppraise_WarningHostRefused(t *testing.T) {
	w := newWorld(t)
	w.record.RootClass = ""
	w.refused(ErrHostNotAffirming)
}

// removedRoots is a platform trust-root store that has removed the
// certificates of the given fingerprints and quarantines none.
type removedRoots []string

func (r removedRoots) RemovedFingerprints() ([]string, error) { return r, nil }

func (removedRoots) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	return nil, nil
}

// PlatformRootSnapshot reads the removals as one snapshot, as the
// appraiser requires of a platform trust-root store. It names public types
// only, as a store outside this module implements it.
func (r removedRoots) PlatformRootSnapshot(context.Context) ([]string, []string, []truststore.RootListPosition, error) {
	return nil, r, nil, nil
}

// A vTPM endorsement intermediate the platform trust-root store has
// withdrawn issues no vTPM EK: no vm result is signed on it.
func TestAppraise_WithdrawnEndorsementIntermediateRefused(t *testing.T) {
	w := newWorld(t)
	appraisal.WithPlatformRoots(removedRoots{truststore.Fingerprint(w.intermediate.Certificate)})(w.quotes)
	w.refused(ErrVTPMEKIssuer)
}

// A host EK authority the platform trust-root store has withdrawn anchors
// no host EK, though the tenant still endorses it and the stored host
// result is fresh.
func TestAppraise_WithdrawnHostEKAuthorityRefused(t *testing.T) {
	w := newWorld(t)
	appraisal.WithPlatformRoots(removedRoots{truststore.Fingerprint(w.manufacturer.Certificate)})(w.quotes)
	w.refused(ErrHostEKRefused)
}

// readCountingRoots is a platform trust-root store whose list moves on
// every read: read n reports the list at position n.
type readCountingRoots struct{ reads atomic.Int64 }

func (*readCountingRoots) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	return nil, nil
}

func (*readCountingRoots) RemovedFingerprints() ([]string, error) { return nil, nil }

func (r *readCountingRoots) PlatformRootSnapshot(context.Context) ([]string, []string, []truststore.RootListPosition, error) {
	n := r.reads.Add(1)
	return nil, nil, []truststore.RootListPosition{{Purpose: truststore.PurposeTPMManufacturer, Sequence: uint64(n)}}, nil
}

// The host checks and the VM quote of one vTPM appraisal are judged by one
// read of the platform trust-root store: a list update between them cannot
// withdraw the host's issuer while the guest is judged by the newer list.
func TestAppraise_OneTrustRootSnapshotForHostAndVM(t *testing.T) {
	w := newWorld(t)
	roots := &readCountingRoots{}
	appraisal.WithPlatformRoots(roots)(w.quotes)
	if _, err := w.appraise(); err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if got := roots.reads.Load(); got != 1 {
		t.Fatalf("the vTPM appraisal read the platform trust-root store %d times, want once", got)
	}
}

// ctxProbeKey is a request-scoped value the appraisal context carries.
type ctxProbeKey struct{}

// ctxRecordingRoots is a platform trust-root store that records the value
// of ctxProbeKey in the context its snapshot is read under.
type ctxRecordingRoots struct{ seen atomic.Value }

func (*ctxRecordingRoots) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	return nil, nil
}

func (*ctxRecordingRoots) RemovedFingerprints() ([]string, error) { return nil, nil }

func (r *ctxRecordingRoots) PlatformRootSnapshot(ctx context.Context) ([]string, []string, []truststore.RootListPosition, error) {
	if v, ok := ctx.Value(ctxProbeKey{}).(string); ok {
		r.seen.Store(v)
	}
	return nil, nil, nil, nil
}

// The vTPM appraisal reads the platform trust-root store under its own
// context, as the ordinary quote path does: a snapshot provider receives
// the request-scoped values, and a cancelled appraisal stops waiting.
func TestAppraise_TrustRootSnapshotReadUnderTheAppraisalContext(t *testing.T) {
	w := newWorld(t)
	roots := &ctxRecordingRoots{}
	appraisal.WithPlatformRoots(roots)(w.quotes)
	w.ctx = context.WithValue(w.ctx, ctxProbeKey{}, "appraisal")
	if _, err := w.appraise(); err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if got, _ := roots.seen.Load().(string); got != "appraisal" {
		t.Fatalf("the snapshot read saw context value %q, want the appraisal's", got)
	}
}

// A failing platform trust-root store refuses the appraisal: its
// withdrawals are never taken as none.
func TestAppraise_PlatformRootsErrorRefused(t *testing.T) {
	w := newWorld(t)
	appraisal.WithPlatformRoots(failingRoots{})(w.quotes)
	w.refused(ErrAppraiserConfig)
}

// failingRoots is a platform trust-root store that cannot be read.
type failingRoots struct{}

func (failingRoots) RemovedFingerprints() ([]string, error) { return nil, errors.New("store down") }

func (failingRoots) CertificatesByPurpose(truststore.CertPurpose) ([]*x509.Certificate, error) {
	return nil, errors.New("store down")
}

func (failingRoots) PlatformRootSnapshot(context.Context) ([]string, []string, []truststore.RootListPosition, error) {
	return nil, nil, nil, errors.New("store down")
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
	w.app.Generations = generations{w.vmRef("vm-2", &w.hostEKKey.PublicKey): 3}
	w.refused(ErrGenerationUnknown)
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

// A host appraisal that skipped or failed the boot event log, or carries
// no event-log check, signs no vm result (#3481).
func TestAppraise_HostResultWithoutPassingEventLogRefused(t *testing.T) {
	for name, outcome := range map[string]appraisal.AppraisalOutcome{
		"skipped": appraisal.AppraisalSkipped,
		"forged":  appraisal.AppraisalForged,
		"none":    "",
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.record.Checks = passing(appraisal.AppraisalCheckAKCertificate, appraisal.AppraisalCheckQuote, appraisal.AppraisalCheckBaseline)
			if outcome != "" {
				w.record.Checks = append(w.record.Checks, appraisal.AppraisalCheck{Name: appraisal.AppraisalCheckEventLog, Outcome: outcome})
			}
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

// VM evidence without the host's binding quote is refused at step 4 with
// its own error, before anything is read from the absent quote.
func TestAppraise_NoBindingQuoteRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.Binding = nil
	w.refused(ErrBindingQuoteMissing)
}

func TestAppraise_HostIsItselfVirtualRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.HostEKCertificate = ekCert(t, w.manufacturer, &w.hostEKKey.PublicKey, "host endorsement key", true)
	w.hostAK.Certificate = akCert(t, w.akCA, &w.hostAK.Key.PublicKey, w.ev.HostEKCertificate, false)
	w.ev.HostAKCertificate = w.hostAK.Certificate
	w.refused(ErrHostIsVirtual)
}

// A host whose own attestation key carries the virtual TPM policy is a
// virtual host, even when its endorsement certificate does not.
func TestAppraise_HostAKMarkedVirtualRefused(t *testing.T) {
	w := newWorld(t)
	w.hostAK.Certificate = akCert(t, w.akCA, &w.hostAK.Key.PublicKey, w.ev.HostEKCertificate, true)
	w.ev.HostAKCertificate = w.hostAK.Certificate
	w.refused(ErrHostIsVirtual)
}

// A stored host result whose root class is virtual cannot root a vm layer.
func TestAppraise_StoredVirtualHostRefused(t *testing.T) {
	w := newWorld(t)
	w.record.RootClass = claims.RootVirtual
	w.refused(ErrHostIsVirtual)
}

// An empty tenant is the system tenant on the signed result, as it is for
// the stored host result.
func TestAppraise_EmptyTenantSignsSystem(t *testing.T) {
	w := newWorldIn(t, "")
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	signed, err := results.Verify(r.Token, &w.resultKey.PublicKey, cryptoagility.Name(types.SigECDSAWithSHA256), w.now)
	if err != nil {
		t.Fatalf("vm result token: %v", err)
	}
	if r.Tenant != scope.TenantName("") || signed.Tenant != scope.TenantName("") {
		t.Fatalf("result tenant %q, signed tenant %q, want %q", r.Tenant, signed.Tenant, scope.TenantName(""))
	}
}

// The signed vm layer is kept as an immutable appraisal record under its
// own identifier.
func TestAppraise_VMLayerKept(t *testing.T) {
	w := newWorld(t)
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	kept, found, err := w.results.Get(w.ctx, testTenant, r.ID)
	if err != nil || !found {
		t.Fatalf("kept vm layer %q: found %v, %v", r.ID, found, err)
	}
	if kept.ID != r.ID || !kept.Verified || kept.RootClass != claims.RootVirtual || len(kept.Results) != 1 || kept.Results[0] != r.Token {
		t.Fatalf("kept vm layer = %+v", kept)
	}
}

// The appraisal identifier, the one a key release and its audit record name,
// reads back the signed vm layer.
func TestAppraise_AppraisalIDRetrievesVMLayer(t *testing.T) {
	w := newWorld(t)
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	if r.AppraisalID == "" || r.ID != appraisal.LayerResultID(r.AppraisalID, string(results.LayerVM)) {
		t.Fatalf("appraisal identifier %q, vm layer jti %q: want the jti under the identifier", r.AppraisalID, r.ID)
	}
	kept, found, err := w.results.GetLayer(w.ctx, testTenant, r.AppraisalID, string(results.LayerVM))
	if err != nil || !found {
		t.Fatalf("vm layer of appraisal %q: found %v, %v", r.AppraisalID, found, err)
	}
	if kept.ID != r.ID || len(kept.Results) != 1 || kept.Results[0] != r.Token {
		t.Fatalf("vm layer of appraisal %q = %+v, want the signed vm result", r.AppraisalID, kept)
	}
	if _, found, err := w.results.GetLayer(w.ctx, testTenant, r.AppraisalID, string(results.LayerHardware)); err != nil || found {
		t.Fatalf("hardware layer of a vm appraisal: found %v, %v; want none", found, err)
	}
}

// The Appraise response and the kept vm layer report the trust-root list
// positions the host checks and the VM quote were judged by: the caller and
// a reader of the layer see the position behind the VM verdict.
func TestAppraise_VMLayerReportsTheTrustRootListPositions(t *testing.T) {
	w := newWorld(t)
	roots := &readCountingRoots{}
	appraisal.WithPlatformRoots(roots)(w.quotes)
	r, err := w.appraise()
	if err != nil {
		t.Fatalf("Appraise: %v", err)
	}
	kept, found, err := w.results.GetLayer(w.ctx, testTenant, r.AppraisalID, string(results.LayerVM))
	if err != nil || !found {
		t.Fatalf("vm layer of appraisal %q: found %v, %v", r.AppraisalID, found, err)
	}
	want := []truststore.RootListPosition{{Purpose: truststore.PurposeTPMManufacturer, Sequence: 1}}
	if !reflect.DeepEqual(r.TrustRootLists, want) {
		t.Fatalf("Appraise reports list positions %+v, want %+v", r.TrustRootLists, want)
	}
	if !reflect.DeepEqual(kept.TrustRootLists, want) {
		t.Fatalf("vm layer reports list positions %+v, want %+v", kept.TrustRootLists, want)
	}
}

func TestAppraise_HostEKNotOfHostAKRefused(t *testing.T) {
	w := newWorld(t)
	w.ev.HostEKCertificate = ekCert(t, w.manufacturer, &w.hostEKKey.PublicKey, "host endorsement key", false)
	w.refused(ErrHostEKNotOfHostAK)
}

// The EK digest names an EK only under the tcg-on-ekPermIdSha256 assigner;
// the same value under another assigner, or none, binds no AK to the EK.
func TestAppraise_PermanentIdentifierOtherAssignerRefused(t *testing.T) {
	for name, assigner := range map[string]asn1.ObjectIdentifier{
		"other": {1, 2, 3, 4},
		"none":  nil,
	} {
		t.Run("vtpm "+name, func(t *testing.T) {
			w := newWorld(t)
			w.vtpmAK.Certificate = akCertAssignedBy(t, w.akCA, &w.vtpmAK.Key.PublicKey, w.ev.VTPMEKCertificate, true, assigner)
			w.ev.VTPMAKCertificate = w.vtpmAK.Certificate
			w.refused(ErrVTPMAKNotOfEK)
		})
		t.Run("host "+name, func(t *testing.T) {
			w := newWorld(t)
			w.hostAK.Certificate = akCertAssignedBy(t, w.akCA, &w.hostAK.Key.PublicKey, w.ev.HostEKCertificate, false, assigner)
			w.ev.HostAKCertificate = w.hostAK.Certificate
			w.refused(ErrHostEKNotOfHostAK)
		})
	}
}

func TestAppraise_BindingHashSHA1Refused(t *testing.T) {
	w := newWorld(t)
	w.ev.Params.BindingHash = "SHA-1"
	w.refused(ErrBindingHash)
}

// The permanent identifier the appraisal compares is the one pkg/ca
// derives for the AK certificate's issuer.
func TestPermanentIdentifierIsTheEKCertificates(t *testing.T) {
	w := newWorld(t)
	want, err := ca.EKCertificatePermanentIdentifier(w.ev.VTPMEKCertificate)
	if err != nil {
		t.Fatal(err)
	}
	got, err := permanentIdentifier(w.ev.VTPMAKCertificate)
	if err != nil || got != want {
		t.Fatalf("permanentIdentifier = %q, %v; want %q", got, err, want)
	}
	if _, err := permanentIdentifier(w.manufacturer.Certificate); err == nil {
		t.Fatal("a certificate without a permanent identifier was read as one")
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
