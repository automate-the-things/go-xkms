//go:build integration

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

// Package virtualtpmappraisal_test appraises the recorded evidence of
// testdata/recorded.json through pkg/attestation/vtpmappraisal at the
// recording's fixed clock: the evidence affirms, and a VM quote with
// another host's binding quote, or with no binding quote, is refused (SPEC
// row virtual-tpm-appraisal). The recording is of software keys standing
// in for a host TPM, a second host's TPM and a vTPM (testdata/README.md).
// VTPM_RECORD=1 records the evidence again.
package virtualtpmappraisal_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/vtpmappraisal"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const recordedPath = "testdata/recorded.json"

// recordedClock is the fixed clock the evidence was recorded at and is
// appraised at.
var recordedClock = time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

// recorded is the recorded evidence. Certificates are DER.
type recorded struct {
	Tenant string            `json:"tenant"`
	VMID   string            `json:"vm-id"`
	Clock  time.Time         `json:"clock"`
	Nonce  []byte            `json:"nonce"`
	Params keyrelease.Params `json:"params"`

	// The tenant's anchors: the TPM manufacturer root (ek-root), the AK
	// CA (ak-root), the reference value CA and the endorsement
	// intermediate that issues vTPM EK certificates.
	ManufacturerRoot        []byte `json:"manufacturer-root"`
	AKRoot                  []byte `json:"ak-root"`
	ReferenceValueRoot      []byte `json:"reference-value-root"`
	EndorsementIntermediate []byte `json:"endorsement-intermediate"`

	ReferenceValuesName string `json:"reference-values-name"`
	ReferenceValues     []byte `json:"reference-values"`

	HostEK     []byte                      `json:"host-ek"`
	HostAK     []byte                      `json:"host-ak"`
	HostResult appraisal.AttestationResult `json:"host-result"`
	HostClock  appraisal.QuoteClock        `json:"host-quote-clock"`
	VTPMEK     []byte                      `json:"vtpm-ek"`
	VTPMAK     []byte                      `json:"vtpm-ak"`
	Binding    *vtpmappraisal.Quote        `json:"binding"`
	Other      *vtpmappraisal.Quote        `json:"other-host-binding"`
	Quote      *vtpmappraisal.Quote        `json:"quote"`
	Generation uint64                      `json:"generation"`
}

type generations map[string]uint64

func (g generations) Generation(_ context.Context, vmID string) (uint64, bool, error) {
	n, ok := g[vmID]
	return n, ok, nil
}

func parse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse recorded certificate: %v", err)
	}
	return cert
}

func pemOf(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// load reads the recording into a tenant's appraisal store and stored
// results, and returns the recording, its evidence and an appraiser at
// the recorded clock.
func load(t *testing.T) (*recorded, *vtpmappraisal.Evidence, *vtpmappraisal.Appraiser) {
	t.Helper()
	raw, err := os.ReadFile(recordedPath)
	if err != nil {
		t.Fatalf("read recorded evidence: %v", err)
	}
	var rec recorded
	if err := json.Unmarshal(raw, &rec); err != nil {
		t.Fatalf("decode recorded evidence: %v", err)
	}
	ctx := context.Background()
	now := func() time.Time { return rec.Clock }
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	// The quote appraiser keeps its results: the completed VM appraisal is
	// stored under the identifier the signed vm result names.
	quoteResults, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("quote results: %v", err)
	}
	quotes, err := appraisal.NewAppraiser(store, appraisal.WithClock(now), appraisal.WithResults(quoteResults))
	if err != nil {
		t.Fatalf("appraiser: %v", err)
	}
	for _, e := range []appraisal.PutEndorsementRequest{
		{Name: "tpm-manufacturer", Kind: appraisal.EndorsementEKRoot, CertificatePEM: pemOf(rec.ManufacturerRoot)},
		{Name: "ak-ca", Kind: appraisal.EndorsementAKRoot, CertificatePEM: pemOf(rec.AKRoot)},
		{Name: "rv-ca", Kind: appraisal.EndorsementReferenceSigner, CertificatePEM: pemOf(rec.ReferenceValueRoot)},
	} {
		if _, err := quotes.PutEndorsement(ctx, rec.Tenant, &e); err != nil {
			t.Fatalf("endorse %s: %v", e.Name, err)
		}
	}
	if _, err := quotes.PutReferenceValues(ctx, rec.Tenant, &appraisal.PutReferenceValuesRequest{Name: rec.ReferenceValuesName, SignedCoRIM: rec.ReferenceValues}); err != nil {
		t.Fatalf("reference values: %v", err)
	}
	stored, err := appraisal.NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatalf("results: %v", err)
	}
	hostResult := rec.HostResult
	if err := stored.Record(ctx, rec.Tenant, rec.HostAK, &hostResult, rec.HostClock); err != nil {
		t.Fatalf("record host result: %v", err)
	}
	intermediate := parse(t, rec.EndorsementIntermediate)
	ev := &vtpmappraisal.Evidence{
		Tenant:            rec.Tenant,
		HostAKCertificate: parse(t, rec.HostAK),
		HostEKCertificate: parse(t, rec.HostEK),
		Binding:           rec.Binding,
		VTPMEKCertificate: parse(t, rec.VTPMEK),
		VTPMEKChain:       []*x509.Certificate{intermediate},
		VTPMAKCertificate: parse(t, rec.VTPMAK),
		Quote:             rec.Quote,
		Nonce:             rec.Nonce,
		Params:            rec.Params,
		ReferenceValues:   rec.ReferenceValuesName,
	}
	// local-keygen-ok: the verifier's result signing key, made per run.
	resultKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("result key: %v", err)
	}
	issuer, err := results.NewIssuer("xkms-verifier", resultKey, cryptoagility.Name(types.SigECDSAWithSHA256), results.WithIssuerClock(now))
	if err != nil {
		t.Fatalf("result issuer: %v", err)
	}
	app := &vtpmappraisal.Appraiser{
		Issuer:                  issuer,
		Results:                 stored,
		Quotes:                  quotes,
		EndorsementIntermediate: intermediate,
		Generations:             generations{rec.VMID: rec.Generation},
		Now:                     now,
	}
	return &rec, ev, app
}

func TestVirtualTPMAppraisal_RecordedEvidenceAffirms(t *testing.T) {
	rec, ev, app := load(t)
	r, err := app.Appraise(context.Background(), ev)
	if err != nil {
		t.Fatalf("Appraise recorded evidence: %v", err)
	}
	if r.Status != results.TierAffirming || r.HostResult != results.TierAffirming {
		t.Fatalf("status %q host.result %q, want affirming", r.Status, r.HostResult)
	}
	if r.RootClass != claims.RootVirtual || r.Boundary != claims.BoundaryHypervisor ||
		r.HostClass != claims.HostClassNone || r.VMID != rec.VMID || r.Generation != rec.Generation {
		t.Fatalf("result fields = %+v", r)
	}
	stored, found, err := app.Quotes.Results().Get(context.Background(), rec.Tenant, strings.TrimSuffix(r.ID, ".vm"))
	if err != nil || !found {
		t.Fatalf("stored appraisal of result %q: found %v err %v", r.ID, found, err)
	}
	if !slices.Contains(stored.Results, r.Token) {
		t.Fatalf("stored appraisal %q does not carry the signed vm result", stored.ID)
	}
	raw, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("encode result: %v", err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("decode result: %v", err)
	}
	for _, k := range []string{"root.class", "vtpm.boundary", "host.class", "host.result", "vtpm.generation"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("result carries no %q", k)
		}
	}
}

func TestVirtualTPMAppraisal_OtherHostBindingQuoteRefused(t *testing.T) {
	rec, ev, app := load(t)
	ev.Binding = rec.Other
	if _, err := app.Appraise(context.Background(), ev); !errors.Is(err, vtpmappraisal.ErrBindingQuoteRefused) {
		t.Fatalf("err = %v, want ErrBindingQuoteRefused", err)
	}
}

func TestVirtualTPMAppraisal_NoBindingQuoteRefused(t *testing.T) {
	_, ev, app := load(t)
	ev.Binding = nil
	if _, err := app.Appraise(context.Background(), ev); !errors.Is(err, vtpmappraisal.ErrBindingQuoteMissing) {
		t.Fatalf("err = %v, want ErrBindingQuoteMissing", err)
	}
}

// recorder issues the recording's certificates, valid around the fixed
// clock.
type recorder struct {
	t      *testing.T
	serial int64
}

func (r *recorder) key() *ecdsa.PrivateKey {
	// local-keygen-ok: stands in for a software TPM's endorsement or attestation key, or a CA key of the recording.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		r.t.Fatalf("generate key: %v", err)
	}
	return k
}

func (r *recorder) issue(tmpl *x509.Certificate, parent *appraisaltest.Authority, pub crypto.PublicKey, signer *ecdsa.PrivateKey) *x509.Certificate {
	r.serial++
	tmpl.SerialNumber = big.NewInt(r.serial)
	tmpl.NotBefore = recordedClock.AddDate(-1, 0, 0)
	tmpl.NotAfter = recordedClock.AddDate(10, 0, 0)
	parentCert := tmpl
	if parent != nil {
		parentCert, signer = parent.Certificate, parent.Key
	}
	// local-keygen-ok: issues the recording's CA, EK and AK certificates.
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parentCert, pub, signer)
	if err != nil {
		r.t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		r.t.Fatalf("parse certificate: %v", err)
	}
	return cert
}

func (r *recorder) authority(cn string, parent *appraisaltest.Authority) *appraisaltest.Authority {
	k := r.key()
	cert := r.issue(&x509.Certificate{
		Subject:               pkix.Name{CommonName: cn},
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, parent, &k.PublicKey, k)
	return &appraisaltest.Authority{Certificate: cert, Key: k}
}

func (r *recorder) ek(parent *appraisaltest.Authority, pub crypto.PublicKey, cn string, virtual bool) *x509.Certificate {
	tmpl := &x509.Certificate{
		Subject:            pkix.Name{CommonName: cn},
		KeyUsage:           x509.KeyUsageKeyEncipherment,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{evidence.OIDTCGKpEKCertificate},
	}
	if virtual {
		tmpl.Policies = []x509.OID{evidence.OIDVirtualTPMPolicy}
	}
	return r.issue(tmpl, parent, pub, nil)
}

func (r *recorder) ak(parent *appraisaltest.Authority, pub crypto.PublicKey, ek *x509.Certificate, virtual bool) *x509.Certificate {
	id, err := ca.EKCertificatePermanentIdentifier(ek)
	if err != nil {
		r.t.Fatalf("permanent identifier: %v", err)
	}
	value, err := ca.MarshalPermanentIdentifier(id, ca.OIDTCGOnEKPermIdSha256)
	if err != nil {
		r.t.Fatalf("marshal permanent identifier: %v", err)
	}
	subject := pkix.Name{CommonName: "attestation key"}
	san, err := ca.BuildSubjectAltName(subject, nil, nil, nil, nil,
		[]ca.OtherName{{TypeID: ca.OIDPermanentIdentifier, Value: value}}, nil)
	if err != nil {
		r.t.Fatalf("subjectAltName: %v", err)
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
	return r.issue(tmpl, parent, pub, nil)
}

func (r *recorder) quote(ak *appraisaltest.AttestationKey, qualifying []byte, pcrs map[uint32][]byte) *vtpmappraisal.Quote {
	q, err := appraisaltest.SignQuote(ak, pcrs, qualifying)
	if err != nil {
		r.t.Fatalf("sign quote: %v", err)
	}
	out := &vtpmappraisal.Quote{Attest: q.Attest, Signature: q.Signature, PCRs: map[int][]byte{}}
	for i, v := range pcrs {
		out.PCRs[int(i)] = v
	}
	return out
}

// TestVirtualTPMAppraisal_Record writes testdata/recorded.json again when
// VTPM_RECORD=1.
func TestVirtualTPMAppraisal_Record(t *testing.T) {
	if os.Getenv("VTPM_RECORD") != "1" {
		t.Skip("VTPM_RECORD=1 records the evidence")
	}
	r := &recorder{t: t}
	manufacturer := r.authority("TPM manufacturer root", nil)
	endorsementRoot := r.authority("endorsement root", nil)
	intermediate := r.authority("endorsement intermediate", endorsementRoot)
	akCA := r.authority("AK CA", nil)
	rvCA := r.authority("reference value CA", nil)
	signerKey := r.key()
	signer := r.issue(&x509.Certificate{
		Subject:  pkix.Name{CommonName: "reference value signer"},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}, rvCA, &signerKey.PublicKey, nil)
	vmPCRs := appraisaltest.PCRValues(0, 4, 7)
	corim, err := appraisaltest.SignCoRIM(vmPCRs, signerKey, []*x509.Certificate{signer})
	if err != nil {
		t.Fatalf("sign CoRIM: %v", err)
	}

	// The host's software TPM and a second host's software TPM.
	hostEKKey, hostAKKey, otherAKKey := r.key(), r.key(), r.key()
	hostEK := r.ek(manufacturer, &hostEKKey.PublicKey, "host endorsement key", false)
	hostAK := &appraisaltest.AttestationKey{Key: hostAKKey, Certificate: r.ak(akCA, &hostAKKey.PublicKey, hostEK, false)}
	otherEKKey := r.key()
	otherEK := r.ek(manufacturer, &otherEKKey.PublicKey, "other host endorsement key", false)
	otherAK := &appraisaltest.AttestationKey{Key: otherAKKey, Certificate: r.ak(akCA, &otherAKKey.PublicKey, otherEK, false)}

	// The vTPM of VM vm-1 on the host.
	const vmID = "vm-1"
	hostDigest, err := evidence.HostEKDigest(hostEK.PublicKey)
	if err != nil {
		t.Fatalf("host EK digest: %v", err)
	}
	vtpmEKKey, vtpmAKKey := r.key(), r.key()
	vtpmEK := r.ek(intermediate, &vtpmEKKey.PublicKey, evidence.VirtualTPMSubject(vmID, hostDigest), true)
	vtpmAK := &appraisaltest.AttestationKey{Key: vtpmAKKey, Certificate: r.ak(akCA, &vtpmAKKey.PublicKey, vtpmEK, true)}

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	params := keyrelease.Params{BindingHash: "SHA-512", Suites: []keyrelease.Suite{keyrelease.SuiteDHKEMP256HKDFSHA256AES256GCM}}
	spki, err := x509.MarshalPKIXPublicKey(&vtpmAKKey.PublicKey)
	if err != nil {
		t.Fatalf("encode vTPM attestation key: %v", err)
	}
	// The binding quote carries the hash of the 64-byte binding digest
	// in the quoted bank (SHA-256, as appraisaltest.SignQuote selects).
	digest, err := keyrelease.VTPMBindingDigest(params, nonce, spki)
	if err != nil {
		t.Fatalf("binding digest: %v", err)
	}
	qualifying, err := keyrelease.VTPMQuoteQualifyingData(digest, crypto.SHA256)
	if err != nil {
		t.Fatalf("binding qualifying data: %v", err)
	}
	rec := recorded{
		Tenant: "acme", VMID: vmID, Clock: recordedClock, Nonce: nonce, Params: params,
		ManufacturerRoot:        manufacturer.Certificate.Raw,
		AKRoot:                  akCA.Certificate.Raw,
		ReferenceValueRoot:      rvCA.Certificate.Raw,
		EndorsementIntermediate: intermediate.Certificate.Raw,
		ReferenceValuesName:     "vm-golden",
		ReferenceValues:         corim,
		HostEK:                  hostEK.Raw,
		HostAK:                  hostAK.Certificate.Raw,
		HostResult: appraisal.AttestationResult{
			ID:       "host-appraisal-1",
			Verified: true,
			Checks: []appraisal.AppraisalCheck{
				{Name: appraisal.AppraisalCheckAKCertificate, Outcome: appraisal.AppraisalPass},
				{Name: appraisal.AppraisalCheckQuote, Outcome: appraisal.AppraisalPass},
				{Name: appraisal.AppraisalCheckEventLog, Outcome: appraisal.AppraisalPass},
				{Name: appraisal.AppraisalCheckBaseline, Outcome: appraisal.AppraisalPass},
			},
			ReferenceValues: "host-golden",
			AppraisedAt:     recordedClock.Add(-time.Minute),
		},
		// appraisaltest.SignQuote stamps TPM clock 1, reset 0, restart 0.
		HostClock:  appraisal.QuoteClock{Clock: 1},
		VTPMEK:     vtpmEK.Raw,
		VTPMAK:     vtpmAK.Certificate.Raw,
		Binding:    r.quote(hostAK, qualifying, appraisaltest.PCRValues(0, 7)),
		Other:      r.quote(otherAK, qualifying, appraisaltest.PCRValues(0, 7)),
		Quote:      r.quote(vtpmAK, nonce, vmPCRs),
		Generation: 1,
	}
	raw, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if err := os.MkdirAll(filepath.Dir(recordedPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(recordedPath, append(raw, '\n'), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
}
