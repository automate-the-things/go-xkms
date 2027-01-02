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

package appraisal

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// verifierWorld is a tenant with endorsed reference values and an attester.
type verifierWorld struct {
	app        *Appraiser
	kv         *faultKV
	ctx        context.Context
	tenant     string
	akCA       *appraisaltest.Authority
	rvCA       *appraisaltest.Authority
	signerCert *x509.Certificate
	signerKey  crypto.Signer
	ak         *appraisaltest.AttestationKey
	pcrs       map[uint32][]byte
	corim      []byte
}

func newVerifierWorld(t testing.TB) *verifierWorld {
	t.Helper()
	w := &verifierWorld{kv: newFaultKV(), ctx: context.Background(), tenant: "acme"}
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(w.kv)})
	if err != nil {
		t.Fatal(err)
	}
	if w.app, err = NewAppraiser(store); err != nil {
		t.Fatal(err)
	}
	if w.akCA, err = appraisaltest.NewAuthority("AK CA"); err != nil {
		t.Fatal(err)
	}
	if w.rvCA, err = appraisaltest.NewAuthority("Reference Value CA"); err != nil {
		t.Fatal(err)
	}
	signerCert, signerKey, err := appraisaltest.SignerUnder(w.rvCA)
	if err != nil {
		t.Fatal(err)
	}
	w.signerCert = signerCert
	w.signerKey = signerKey
	if w.ak, err = appraisaltest.IssueAttestationKey(w.akCA, true); err != nil {
		t.Fatal(err)
	}
	w.pcrs = appraisaltest.PCRValues(0, 4, 7)
	if w.corim, err = appraisaltest.SignCoRIM(w.pcrs, signerKey, []*x509.Certificate{signerCert}); err != nil {
		t.Fatal(err)
	}
	return w
}

func (w *verifierWorld) endorse(t testing.TB) {
	t.Helper()
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "ak-ca", Kind: EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()}); err != nil {
		t.Fatalf("PutEndorsement ak-root: %v", err)
	}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "rv-ca", Kind: EndorsementReferenceSigner, CertificatePEM: w.rvCA.CertificatePEM()}); err != nil {
		t.Fatalf("PutEndorsement reference-signer: %v", err)
	}
	if _, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "golden", SignedCoRIM: w.corim}); err != nil {
		t.Fatalf("PutReferenceValues: %v", err)
	}
}

func (w *verifierWorld) appraise(t *testing.T, pcrs map[uint32][]byte, nonce []byte, signNonce []byte) *AttestationResult {
	t.Helper()
	quote, err := appraisaltest.SignQuote(w.ak, pcrs, signNonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             pcrs,
		ReferenceValues:  "golden",
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	return result
}

func outcomeOf(r *AttestationResult, check string) AppraisalOutcome {
	for _, c := range r.Checks {
		if c.Name == check {
			return c.Outcome
		}
	}
	return ""
}

func TestVerifier_AppraisesGenuineEvidenceAgainstSignedReferenceValues(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	nonce := []byte("verifier-nonce-1")
	result := w.appraise(t, w.pcrs, nonce, nonce)

	if !result.Verified || result.CryptographicFailure {
		t.Fatalf("result = %+v, want verified", result)
	}
	for _, check := range []string{AppraisalCheckAKCertificate, AppraisalCheckQuote, AppraisalCheckBaseline} {
		if outcomeOf(result, check) != AppraisalPass {
			t.Fatalf("%s = %s, want pass (%+v)", check, outcomeOf(result, check), result.Checks)
		}
	}
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalSkipped {
		t.Fatalf("event log = %s, want skipped without a log", outcomeOf(result, AppraisalCheckEventLog))
	}
	if result.BaselineSource != BaselineSourceSigned || result.ManifestID == "" || result.Signer == "" || result.ReferenceValues != "golden" {
		t.Fatalf("result does not identify its signed baseline: %+v", result)
	}
}

// TestVerifier_BaselineUsesTheQuotedBankNotTheSigningHash drives a quote
// whose signing scheme hash (SHA-384, named by the PCR digest length) differs
// from its PCR bank (SHA-256), as a TPM produces when an attestation key with
// a SHA-384 scheme quotes the SHA-256 bank. The quoted registers are SHA-256
// values, so the reference values must be read in the bank's algorithm; read
// in the signing hash they hold no digest for any PCR and the baseline could
// never pass.
func TestVerifier_BaselineUsesTheQuotedBankNotTheSigningHash(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	nonce := []byte("verifier-nonce-bank")

	indices := []uint32{0, 4, 7}
	pcrDigest := sha512.New384()
	selection := make([]uint, 0, len(indices))
	for _, idx := range indices {
		pcrDigest.Write(w.pcrs[idx])
		selection = append(selection, uint(idx))
	}
	attest := tpm2.Marshal(tpm2.TPMSAttest{
		Magic:           tpm2.TPMGeneratedValue,
		Type:            tpm2.TPMSTAttestQuote,
		QualifiedSigner: tpm2.TPM2BName{Buffer: []byte("ak")},
		ExtraData:       tpm2.TPM2BData{Buffer: nonce},
		ClockInfo:       tpm2.TPMSClockInfo{Clock: 1, Safe: true},
		Attested: tpm2.NewTPMUAttest(tpm2.TPMSTAttestQuote, &tpm2.TPMSQuoteInfo{
			PCRSelect: tpm2.TPMLPCRSelection{PCRSelections: []tpm2.TPMSPCRSelection{{
				Hash:      tpm2.TPMAlgSHA256,
				PCRSelect: tpm2.PCClientCompatible.PCRs(selection...),
			}}},
			PCRDigest: tpm2.TPM2BDigest{Buffer: pcrDigest.Sum(nil)},
		}),
	})
	signed := sha512.Sum384(attest)
	signature, err := ecdsa.SignASN1(rand.Reader, w.ak.Key, signed[:])
	if err != nil {
		t.Fatal(err)
	}

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		Quote:            attest,
		Signature:        signature,
		Nonce:            nonce,
		PCRs:             w.pcrs,
		ReferenceValues:  "golden",
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if outcomeOf(result, AppraisalCheckQuote) != AppraisalPass {
		t.Fatalf("quote = %s, want pass: the SHA-384 scheme over the SHA-256 bank must verify (%+v)", outcomeOf(result, AppraisalCheckQuote), result.Checks)
	}
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalPass || !result.Verified {
		t.Fatalf("baseline = %s, want pass against the SHA-256 reference values (%+v)", outcomeOf(result, AppraisalCheckBaseline), result.Checks)
	}
}

func TestVerifier_PinnedKeySigner(t *testing.T) {
	w := newVerifierWorld(t)
	signer, err := appraisaltest.NewAuthority("pinned signer")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := signer.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	corim, err := appraisaltest.SignCoRIM(w.pcrs, signer.Key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "pinned", Kind: EndorsementReferenceSigner, PublicKeyPEM: pub}); err != nil {
		t.Fatalf("PutEndorsement: %v", err)
	}
	rv, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "pinned-golden", SignedCoRIM: corim})
	if err != nil {
		t.Fatalf("PutReferenceValues: %v", err)
	}
	if len(rv.PCRIndices) != 3 || rv.PCRIndices[0] != 0 || rv.PCRIndices[2] != 7 {
		t.Fatalf("PCR indices = %v, want [0 4 7]", rv.PCRIndices)
	}
}

// TestVerifier_RefusesTrustOnFirstUse pins the TOFU fix: reference values
// that no stored signer endorses are refused, however plausible they look.
func TestVerifier_RefusesTrustOnFirstUse(t *testing.T) {
	w := newVerifierWorld(t)
	_, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "golden", SignedCoRIM: w.corim})
	var rejected *ReferenceValuesRejectedError
	if !errors.As(err, &rejected) || !strings.Contains(rejected.Reason, "first use") {
		t.Fatalf("no signer stored: %v, want a TOFU refusal", err)
	}

	other, err := appraisaltest.NewAuthority("some other CA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "other", Kind: EndorsementReferenceSigner, CertificatePEM: other.CertificatePEM()}); err != nil {
		t.Fatal(err)
	}
	_, err = w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "golden", SignedCoRIM: w.corim})
	if !errors.As(err, &rejected) || !errors.Is(err, ErrReferenceValuesRejected) {
		t.Fatalf("unendorsed signer: %v, want ReferenceValuesRejectedError", err)
	}
}

func TestVerifier_DivergentPCRIsACryptographicFailure(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	tampered := appraisaltest.PCRValues(0, 4, 7)
	tampered[4] = appraisaltest.PCRValues(9)[9]
	nonce := []byte("n")
	result := w.appraise(t, tampered, nonce, nonce)
	if result.Verified || !result.CryptographicFailure || outcomeOf(result, AppraisalCheckBaseline) != AppraisalForged {
		t.Fatalf("result = %+v, want a forged baseline", result)
	}
	if outcomeOf(result, AppraisalCheckQuote) != AppraisalPass {
		t.Fatal("the quote itself is genuine")
	}
}

func TestVerifier_WrongNonceIsForged(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	result := w.appraise(t, w.pcrs, []byte("expected"), []byte("replayed"))
	if result.Verified || !result.CryptographicFailure || outcomeOf(result, AppraisalCheckQuote) != AppraisalForged {
		t.Fatalf("result = %+v, want a forged quote", result)
	}
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent {
		t.Fatal("a baseline is not evaluated over an unverified quote")
	}
}

func TestVerifier_UnrestrictedAKIsForged(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	var err error
	if w.ak, err = appraisaltest.IssueAttestationKey(w.akCA, false); err != nil {
		t.Fatal(err)
	}
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if result.Verified || outcomeOf(result, AppraisalCheckAKCertificate) != AppraisalForged {
		t.Fatalf("result = %+v, want the AK certificate refused", result)
	}
}

func TestVerifier_MissingAnchorsAreAbsencesNotForgeries(t *testing.T) {
	w := newVerifierWorld(t)
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if result.Verified || result.CryptographicFailure {
		t.Fatalf("result = %+v, want unverified without a cryptographic failure", result)
	}
	if outcomeOf(result, AppraisalCheckAKCertificate) != AppraisalAbsent || outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent {
		t.Fatalf("checks = %+v", result.Checks)
	}
}

// TestVerifier_DeletingTheSignerWithdrawsItsBaselines proves the signature is
// re-checked at every appraisal.
func TestVerifier_DeletingTheSignerWithdrawsItsBaselines(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "rv-ca"}); err != nil {
		t.Fatal(err)
	}
	result := w.appraise(t, w.pcrs, []byte("n"), []byte("n"))
	if result.Verified || outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent {
		t.Fatalf("result = %+v, want the baseline withdrawn", result)
	}
}

func TestVerifier_EventLogAndUnknownReferenceValues(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, []byte("n"))
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: []byte("n"), PCRs: w.pcrs, EventLog: []byte{1, 2, 3}, ReferenceValues: "no-such",
	})
	if err != nil {
		t.Fatal(err)
	}
	if outcomeOf(result, AppraisalCheckEventLog) != AppraisalForged {
		t.Fatalf("malformed event log = %s, want forged", outcomeOf(result, AppraisalCheckEventLog))
	}
	if outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent {
		t.Fatalf("unknown reference values = %s, want absent", outcomeOf(result, AppraisalCheckBaseline))
	}
	result, err = w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{Nonce: []byte("n")})
	if err != nil {
		t.Fatal(err)
	}
	if result.Verified || outcomeOf(result, AppraisalCheckAKCertificate) != AppraisalAbsent || outcomeOf(result, AppraisalCheckBaseline) != AppraisalAbsent {
		t.Fatalf("empty evidence = %+v", result.Checks)
	}
}

func TestVerifier_EndorsementValidation(t *testing.T) {
	w := newVerifierWorld(t)
	ak, err := appraisaltest.IssueAttestationKey(w.akCA, true)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := w.rvCA.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]*PutEndorsementRequest{
		"bad kind":        {Name: "x", Kind: "nope", CertificatePEM: w.akCA.CertificatePEM()},
		"neither":         {Name: "x", Kind: EndorsementAKRoot},
		"both":            {Name: "x", Kind: EndorsementReferenceSigner, CertificatePEM: w.akCA.CertificatePEM(), PublicKeyPEM: pub},
		"ak-root key":     {Name: "x", Kind: EndorsementAKRoot, PublicKeyPEM: pub},
		"not a CA":        {Name: "x", Kind: EndorsementAKRoot, CertificatePEM: ak.CertificatePEM()},
		"garbage cert":    {Name: "x", Kind: EndorsementAKRoot, CertificatePEM: []byte("junk")},
		"garbage key":     {Name: "x", Kind: EndorsementReferenceSigner, PublicKeyPEM: []byte("junk")},
		"slash in name":   {Name: "a/b", Kind: EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()},
		"empty name":      {Name: "", Kind: EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()},
		"oversize name":   {Name: strings.Repeat("n", 254), Kind: EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()},
		"reference roots": {Name: "x", Kind: EndorsementReferenceSigner, CertificatePEM: ak.CertificatePEM()},
	}
	for name, req := range cases {
		want := ErrEndorsementInvalid
		if strings.HasSuffix(name, " name") {
			want = ErrInvalidName
		}
		if _, err := w.app.PutEndorsement(w.ctx, w.tenant, req); !errors.Is(err, want) {
			t.Fatalf("%s: %v, want %v", name, err, want)
		}
	}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, nil); !errors.Is(err, ErrNilRequest) {
		t.Fatalf("nil: %v", err)
	}
}

// TestVerifier_EndorsementStoresOnlyTheCertificate checks that an upload
// carrying any PEM block beyond its one certificate is refused, and that a
// plain certificate is stored as its re-encoded DER.
func TestVerifier_EndorsementStoresOnlyTheCertificate(t *testing.T) {
	w := newVerifierWorld(t)
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret key material")})
	extra := append(append([]byte{}, w.akCA.CertificatePEM()...), keyBlock...)
	req := &PutEndorsementRequest{Name: "extra", Kind: EndorsementAKRoot, CertificatePEM: extra}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, req); !errors.Is(err, ErrEndorsementInvalid) {
		t.Fatalf("certificate + private key: %v, want %v", err, ErrEndorsementInvalid)
	}
	pub, err := w.rvCA.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	keyReq := &PutEndorsementRequest{Name: "extra-key", Kind: EndorsementReferenceSigner, PublicKeyPEM: append(append([]byte{}, pub...), keyBlock...)}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, keyReq); !errors.Is(err, ErrEndorsementInvalid) {
		t.Fatalf("public key + private key: %v, want %v", err, ErrEndorsementInvalid)
	}

	block, _ := pem.Decode(w.akCA.CertificatePEM())
	padded := append([]byte("leading text\n"), w.akCA.CertificatePEM()...)
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "plain", Kind: EndorsementAKRoot, CertificatePEM: padded}); err != nil {
		t.Fatalf("plain certificate: %v", err)
	}
	list, err := w.app.ListEndorsements(w.ctx, w.tenant, &ListEndorsementsRequest{})
	if err != nil {
		t.Fatal(err)
	}
	want := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes})
	for _, e := range list.Endorsements {
		if e.Name == "extra" || e.Name == "extra-key" {
			t.Fatalf("refused endorsement %q was stored", e.Name)
		}
		if e.Name == "plain" {
			if !bytes.Equal(e.CertificatePEM, want) {
				t.Fatalf("stored certificate = %q, want the re-encoded DER", e.CertificatePEM)
			}
			return
		}
	}
	t.Fatal("plain certificate not listed")
}

func TestVerifier_ListEndorsementsRedactsLegacyPrivateMaterial(t *testing.T) {
	w := newVerifierWorld(t)
	keyBlock := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("secret key material")})
	mixed := append(append([]byte{}, w.akCA.CertificatePEM()...), keyBlock...)
	if err := w.app.store.PutEndorsement(w.ctx, w.tenant, &Endorsement{Name: "legacy", Kind: EndorsementAKRoot, CertificatePEM: mixed}); err != nil {
		t.Fatal(err)
	}
	pub, err := w.rvCA.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	mixedKey := append(append([]byte{}, pub...), keyBlock...)
	if err := w.app.store.PutEndorsement(w.ctx, w.tenant, &Endorsement{Name: "legacy-key", Kind: EndorsementReferenceSigner, PublicKeyPEM: mixedKey}); err != nil {
		t.Fatal(err)
	}
	list, err := w.app.ListEndorsements(w.ctx, w.tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Endorsements) != 2 {
		t.Fatalf("listed %d endorsements, want 2", len(list.Endorsements))
	}
	block, _ := pem.Decode(w.akCA.CertificatePEM())
	for _, e := range list.Endorsements {
		for _, material := range [][]byte{e.CertificatePEM, e.PublicKeyPEM} {
			if bytes.Contains(material, []byte("PRIVATE KEY")) || bytes.Contains(material, []byte("secret key material")) {
				t.Fatalf("endorsement %q lists private key material: %q", e.Name, material)
			}
		}
		switch e.Name {
		case "legacy":
			if want := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}); !bytes.Equal(e.CertificatePEM, want) {
				t.Fatalf("legacy certificate = %q, want the re-encoded certificate", e.CertificatePEM)
			}
		case "legacy-key":
			if !bytes.Contains(e.PublicKeyPEM, []byte("PUBLIC KEY")) {
				t.Fatalf("legacy public key = %q, want the public key block", e.PublicKeyPEM)
			}
		}
	}
}

// A legacy endorsement lists only the object appraisal uses: the first PEM
// block, or the whole value read as DER when it holds no PEM.
func TestVerifier_ListEndorsementsListsTheEffectiveLegacyObject(t *testing.T) {
	w := newVerifierWorld(t)
	akBlock, _ := pem.Decode(w.akCA.CertificatePEM())
	wantAK := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: akBlock.Bytes})
	pub, err := w.rvCA.PublicKeyPEM()
	if err != nil {
		t.Fatal(err)
	}
	keyBlock, _ := pem.Decode(pub)
	wantKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: keyBlock.Bytes})
	trailing := append(append([]byte{}, w.akCA.CertificatePEM()...), w.rvCA.CertificatePEM()...)
	trailingKey := append(append([]byte{}, pub...), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte("not a key")})...)
	legacy := []*Endorsement{
		{Name: "raw-der", Kind: EndorsementAKRoot, CertificatePEM: akBlock.Bytes},
		{Name: "trailing", Kind: EndorsementAKRoot, CertificatePEM: trailing},
		{Name: "raw-der-key", Kind: EndorsementReferenceSigner, PublicKeyPEM: keyBlock.Bytes},
		{Name: "trailing-key", Kind: EndorsementReferenceSigner, PublicKeyPEM: trailingKey},
	}
	for _, e := range legacy {
		if err := w.app.store.PutEndorsement(w.ctx, w.tenant, e); err != nil {
			t.Fatal(err)
		}
	}
	list, err := w.app.ListEndorsements(w.ctx, w.tenant, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Endorsements) != len(legacy) {
		t.Fatalf("listed %d endorsements, want %d", len(list.Endorsements), len(legacy))
	}
	for _, e := range list.Endorsements {
		switch e.Name {
		case "raw-der", "trailing":
			if !bytes.Equal(e.CertificatePEM, wantAK) {
				t.Fatalf("%s certificate = %q, want only the effective certificate", e.Name, e.CertificatePEM)
			}
		case "raw-der-key", "trailing-key":
			if !bytes.Equal(e.PublicKeyPEM, wantKey) {
				t.Fatalf("%s public key = %q, want only the effective key", e.Name, e.PublicKeyPEM)
			}
		}
	}
}

// TestVerifier_AppraiseQuoteBoundsPCRSet checks that the shared appraisal
// path refuses a PCR set larger than a TPM's bank or naming an index outside
// it, before any copy or diagnostic is built from it.
func TestVerifier_AppraiseQuoteBoundsPCRSet(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	value := make([]byte, sha256.Size)
	oversized := make(map[uint32][]byte, 4096)
	for i := uint32(0); i < 4096; i++ {
		oversized[i] = value
	}
	cases := map[string]map[uint32][]byte{
		"oversized":    oversized,
		"out of range": {0: value, 1 << 30: value},
	}
	for name, pcrs := range cases {
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(),
			Nonce:            []byte("n"),
			PCRs:             pcrs,
			ReferenceValues:  "golden",
		})
		if err != nil {
			t.Fatalf("%s: %v, want an attestation result", name, err)
		}
		if result.Verified || !result.CryptographicFailure || outcomeOf(result, AppraisalCheckQuote) != AppraisalForged {
			t.Fatalf("%s: result = %+v, want a forged quote check", name, result)
		}
		if outcomeOf(result, AppraisalCheckAKCertificate) != AppraisalPass {
			t.Fatalf("%s: the AK certificate verdict is kept", name)
		}
		for _, check := range result.Checks {
			if len(check.Reason) > 512 {
				t.Fatalf("%s: %s diagnostic is %d bytes", name, check.Name, len(check.Reason))
			}
		}
	}
}

func TestVerifier_OutOfRangePCRKeepsEarlierVerdicts(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	value := make([]byte, sha256.Size)
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: []byte("-----BEGIN CERTIFICATE-----\nZm9yZ2Vk\n-----END CERTIFICATE-----\n"),
		Nonce:            []byte("n"),
		PCRs:             map[uint32][]byte{0: value, 99: value},
		ReferenceValues:  "golden",
	})
	if err != nil {
		t.Fatalf("AppraiseQuote: %v, want an attestation result", err)
	}
	if result.Verified || !result.CryptographicFailure {
		t.Fatalf("result = %+v, want a cryptographic failure", result)
	}
	if outcomeOf(result, AppraisalCheckAKCertificate) != AppraisalForged {
		t.Fatalf("result = %+v, want the forged AK certificate verdict kept", result)
	}
	if outcomeOf(result, AppraisalCheckQuote) != AppraisalForged {
		t.Fatalf("result = %+v, want the out-of-range PCR set reported as a failed quote check", result)
	}
}

func TestVerifier_RecordsListGetDeleteAndTenancy(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)

	listed, err := w.app.ListEndorsements(w.ctx, w.tenant, &ListEndorsementsRequest{Kind: EndorsementAKRoot})
	if err != nil || len(listed.Endorsements) != 1 || listed.Endorsements[0].Name != "ak-ca" {
		t.Fatalf("ListEndorsements(ak-root) = %+v, %v", listed, err)
	}
	all, err := w.app.ListEndorsements(w.ctx, w.tenant, nil)
	if err != nil || len(all.Endorsements) != 2 || all.Endorsements[0].Name != "ak-ca" {
		t.Fatalf("ListEndorsements = %+v, %v", all, err)
	}

	rv, err := w.app.GetReferenceValues(w.ctx, w.tenant, &GetReferenceValuesRequest{Name: "golden"})
	if err != nil || len(rv.SignedCoRIM) == 0 || rv.ManifestID == "" {
		t.Fatalf("GetReferenceValues = %+v, %v", rv, err)
	}
	rvs, err := w.app.ListReferenceValues(w.ctx, w.tenant)
	if err != nil || len(rvs.ReferenceValues) != 1 || rvs.ReferenceValues[0].SignedCoRIM != nil {
		t.Fatalf("ListReferenceValues = %+v, %v (bodies are omitted)", rvs, err)
	}

	// Another tenant sees none of it.
	if none, err := w.app.ListEndorsements(w.ctx, "globex", nil); err != nil || len(none.Endorsements) != 0 {
		t.Fatalf("another tenant listed %+v, %v", none, err)
	}
	if _, err := w.app.GetReferenceValues(w.ctx, "globex", &GetReferenceValuesRequest{Name: "golden"}); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("another tenant read reference values: %v", err)
	}

	if err := w.app.DeleteReferenceValues(w.ctx, w.tenant, &DeleteReferenceValuesRequest{Name: "golden"}); err != nil {
		t.Fatal(err)
	}
	if err := w.app.DeleteReferenceValues(w.ctx, w.tenant, &DeleteReferenceValuesRequest{Name: "golden"}); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("second delete = %v, want not found", err)
	}
	if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "nope"}); !errors.Is(err, ErrRecordNotFound) {
		t.Fatalf("delete missing endorsement = %v", err)
	}
	if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "a/b"}); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("delete bad name = %v", err)
	}
	for name, err := range map[string]error{
		"get nil":   func() error { _, err := w.app.GetReferenceValues(w.ctx, w.tenant, nil); return err }(),
		"put nil":   func() error { _, err := w.app.PutReferenceValues(w.ctx, w.tenant, nil); return err }(),
		"del nil":   w.app.DeleteReferenceValues(w.ctx, w.tenant, nil),
		"del e nil": w.app.DeleteEndorsement(w.ctx, w.tenant, nil),
		"appraise":  func() error { _, err := w.app.AppraiseQuote(w.ctx, w.tenant, nil); return err }(),
		"get badnm": func() error {
			_, err := w.app.GetReferenceValues(w.ctx, w.tenant, &GetReferenceValuesRequest{Name: ""})
			return err
		}(),
		"put badnm": func() error {
			_, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: ""})
			return err
		}(),
		"put nobody": func() error {
			_, err := w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "x"})
			return err
		}(),
	} {
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
	}
}

func TestVerifier_StoreFailures(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	w.kv.failReads, w.kv.failWrites = true, true
	checks := map[string]error{}
	_, checks["put endorsement"] = w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "x", Kind: EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()})
	_, checks["list endorsements"] = w.app.ListEndorsements(w.ctx, w.tenant, nil)
	_, checks["put refvals"] = w.app.PutReferenceValues(w.ctx, w.tenant, &PutReferenceValuesRequest{Name: "x", SignedCoRIM: w.corim})
	_, checks["get refvals"] = w.app.GetReferenceValues(w.ctx, w.tenant, &GetReferenceValuesRequest{Name: "golden"})
	_, checks["list refvals"] = w.app.ListReferenceValues(w.ctx, w.tenant)
	checks["delete refvals"] = w.app.DeleteReferenceValues(w.ctx, w.tenant, &DeleteReferenceValuesRequest{Name: "golden"})
	_, checks["appraise"] = w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{AKCertificatePEM: w.ak.CertificatePEM(), ReferenceValues: "golden"})
	for name, err := range checks {
		if !errors.Is(err, ErrStoreUnavailable) {
			t.Fatalf("%s against a failing store = %v, want ErrStoreUnavailable", name, err)
		}
	}
}

func TestComparePCRBaseline(t *testing.T) {
	a, b := []byte{1, 1}, []byte{2, 2}
	if got, _ := comparePCRBaseline(map[int][]byte{0: a}, map[int][][]byte{0: {b, a}}); got.Outcome != AppraisalPass {
		t.Fatalf("a second acceptable digest = %+v, want pass", got)
	}
	if got, _ := comparePCRBaseline(map[int][]byte{0: a, 1: a}, map[int][][]byte{0: {a}}); got.Outcome != AppraisalAbsent {
		t.Fatalf("index set mismatch = %+v, want absent", got)
	}
	if got, _ := comparePCRBaseline(map[int][]byte{0: a}, map[int][][]byte{}); got.Outcome != AppraisalAbsent {
		t.Fatalf("no reference digests = %+v, want absent", got)
	}
	if got, _ := comparePCRBaseline(map[int][]byte{0: a}, map[int][][]byte{0: {b}}); got.Outcome != AppraisalForged {
		t.Fatalf("divergent value = %+v, want forged", got)
	}

	// The cases below moved here from orchestration's TestVerifyExpectedPCRs
	// when the Tier 1 golden comparison moved onto the Verifier.
	golden := bytes.Repeat([]byte{0xAB}, sha256.Size)

	t.Run("MatchingSetPasses", func(t *testing.T) {
		got, divergences := comparePCRBaseline(
			map[int][]byte{7: golden, 8: {0x01}},
			map[int][][]byte{7: {golden}, 8: {{0x01}}},
		)
		if got.Outcome != AppraisalPass || len(divergences) != 0 {
			t.Fatalf("matching set = %+v, %+v; want pass with no divergence", got, divergences)
		}
	})

	t.Run("AbsentPCRIsAMismatch", func(t *testing.T) {
		got, divergences := comparePCRBaseline(map[int][]byte{}, map[int][][]byte{7: {golden}})
		if got.Outcome == AppraisalPass {
			t.Fatalf("absent PCR = %+v, want a failing baseline", got)
		}
		if len(divergences) != 1 || divergences[0].Index != 7 || divergences[0].Quoted != nil {
			t.Fatalf("divergences = %+v, want PCR 7 with no quoted value", divergences)
		}
	})

	t.Run("ExtraQuotedPCRIsAbsent", func(t *testing.T) {
		got, divergences := comparePCRBaseline(
			map[int][]byte{7: golden, 8: {0x01}},
			map[int][][]byte{7: {golden}},
		)
		if got.Outcome != AppraisalAbsent {
			t.Fatalf("extra quoted PCR = %+v, want absent", got)
		}
		if len(divergences) != 1 || divergences[0].Index != 8 || divergences[0].Expected != nil {
			t.Fatalf("divergences = %+v, want PCR 8 with no reference digest", divergences)
		}
	})

	t.Run("LowestFailingIndexIsReported", func(t *testing.T) {
		got, divergences := comparePCRBaseline(
			map[int][]byte{0: {0x01}, 7: {0x02}, 14: {0x03}},
			map[int][][]byte{14: {golden}, 0: {golden}, 7: {golden}},
		)
		if got.Outcome != AppraisalForged {
			t.Fatalf("divergent set = %+v, want forged", got)
		}
		if len(divergences) != 3 || divergences[0].Index != 0 {
			t.Fatalf("divergences = %+v, want all three with the lowest failing index 0 first", divergences)
		}
		if !bytes.Equal(divergences[0].Quoted, []byte{0x01}) || !bytes.Equal(divergences[0].Expected[0], golden) {
			t.Fatalf("divergence 0 = %+v, want the quoted and expected digests", divergences[0])
		}
	})
}

func TestVerifierErrors_Messages(t *testing.T) {
	cause := errors.New("c")
	for _, err := range []error{
		&NameError{Name: "a/b"},
		&EndorsementInvalidError{Reason: "r"},
		&RecordNotFoundError{Kind: "k", Name: "n"},
		&ReferenceValuesRejectedError{Reason: "r", Cause: cause},
		&StoreError{Op: "get", Key: "k", Err: cause},
		&ConfigError{Field: "f", Reason: "r", Cause: cause},
		&TenantError{Tenant: "a/b", Cause: cause},
	} {
		if err.Error() == "" {
			t.Fatalf("%T has an empty message", err)
		}
	}
	if !errors.Is(&ReferenceValuesRejectedError{Cause: cause}, cause) {
		t.Fatal("ReferenceValuesRejectedError does not unwrap")
	}
}

// BenchmarkAppraiseQuote measures one full appraisal: AK chain, quote
// signature, PCR digest and the signed-baseline comparison (including the
// CoRIM signature re-check).
func BenchmarkAppraiseQuote(b *testing.B) {
	w := newVerifierWorld(b)
	w.endorse(b)
	nonce := []byte("bench")
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
	if err != nil {
		b.Fatal(err)
	}
	req := &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Quote: quote.Attest, Signature: quote.Signature,
		Nonce: nonce, PCRs: w.pcrs, ReferenceValues: "golden",
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := w.app.AppraiseQuote(w.ctx, w.tenant, req); err != nil {
			b.Fatal(err)
		}
	}
}

// The Verifier fails closed: on every verb, a request with no tenant bound
// stores, reads and appraises nothing, never acting as the system tenant.
func TestAppraiser_RefusesAnInvalidTenant(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	quote, err := appraisaltest.SignQuote(w.ak, map[uint32][]byte{0: make([]byte, 32)}, []byte("nonce"))
	if err != nil {
		t.Fatal(err)
	}
	bad := "a/b"
	checks := map[string]error{
		"DeleteEndorsement":     w.app.DeleteEndorsement(w.ctx, bad, &DeleteEndorsementRequest{Name: "ak-ca"}),
		"DeleteReferenceValues": w.app.DeleteReferenceValues(w.ctx, bad, &DeleteReferenceValuesRequest{Name: "golden"}),
	}
	_, checks["PutEndorsement"] = w.app.PutEndorsement(w.ctx, bad, &PutEndorsementRequest{Name: "ak-ca2", Kind: EndorsementAKRoot, CertificatePEM: w.akCA.CertificatePEM()})
	_, checks["ListEndorsements"] = w.app.ListEndorsements(w.ctx, bad, nil)
	_, checks["PutReferenceValues"] = w.app.PutReferenceValues(w.ctx, bad, &PutReferenceValuesRequest{Name: "golden2", SignedCoRIM: w.corim})
	_, checks["GetReferenceValues"] = w.app.GetReferenceValues(w.ctx, bad, &GetReferenceValuesRequest{Name: "golden"})
	_, checks["ListReferenceValues"] = w.app.ListReferenceValues(w.ctx, bad)
	_, checks["AppraiseQuote"] = w.app.AppraiseQuote(w.ctx, bad, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            []byte("nonce"),
		PCRs:             map[uint32][]byte{0: make([]byte, 32)},
		ReferenceValues:  "golden",
	})
	for op, err := range checks {
		if !errors.Is(err, ErrInvalidTenant) {
			t.Errorf("%s with tenant %q = %v, want ErrInvalidTenant", op, bad, err)
		}
	}
	// The tenant's records are untouched.
	if list, err := w.app.ListEndorsements(w.ctx, w.tenant, nil); err != nil || len(list.Endorsements) != 2 {
		t.Fatalf("acme's endorsements after the refusals = %+v, %v", list, err)
	}
}

// rootClassWorld is a verifierWorld whose tenant also endorses a TPM
// manufacturer's ek-root, and whose appraiser knows the endorsement
// intermediate a virtualization platform issues EK certificates under.
type rootClassWorld struct {
	*verifierWorld
	manufacturer *appraisaltest.Authority
	intermediate *appraisaltest.Authority
	stranger     *appraisaltest.Authority

	// assigner is the permanentIdentifier assigner akNamingEK writes:
	// nil writes tcg-on-ekPermIdSha256, and noAssigner writes none.
	assigner   asn1.ObjectIdentifier
	noAssigner bool
}

// testOIDTCGOnEKPermIDSha256 is tcg-on-ekPermIdSha256, the assigner of a
// permanent identifier that is the SHA-256 of an EK certificate.
var testOIDTCGOnEKPermIDSha256 = asn1.ObjectIdentifier{2, 23, 133, 12, 1}

func newRootClassWorld(t *testing.T) *rootClassWorld {
	t.Helper()
	w := &rootClassWorld{verifierWorld: newVerifierWorld(t)}
	w.endorse(t)
	var err error
	if w.manufacturer, err = appraisaltest.NewAuthority("TPM Manufacturer EK CA"); err != nil {
		t.Fatal(err)
	}
	platform, err := appraisaltest.NewAuthority("Platform Root")
	if err != nil {
		t.Fatal(err)
	}
	if w.intermediate, err = appraisaltest.NewIntermediateAuthority(platform, "Endorsement Intermediate"); err != nil {
		t.Fatal(err)
	}
	if w.stranger, err = appraisaltest.NewAuthority("Unendorsed EK CA"); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.PutEndorsement(w.ctx, w.tenant, &PutEndorsementRequest{Name: "tpm-maker", Kind: EndorsementEKRoot, CertificatePEM: w.manufacturer.CertificatePEM()}); err != nil {
		t.Fatalf("PutEndorsement ek-root: %v", err)
	}
	WithEndorsementIntermediate(w.intermediate.Certificate)(w.app)
	return w
}

// issueEK issues an endorsement key certificate under ca, carrying the
// virtual TPM policy when virtual.
func issueEK(t *testing.T, ca *appraisaltest.Authority, virtual bool) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "endorsement key"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment,
		UnknownExtKeyUsage:    []asn1.ObjectIdentifier{evidence.OIDTCGKpEKCertificate},
		BasicConstraintsValid: true,
	}
	if virtual {
		tmpl.Policies = []x509.OID{evidence.OIDVirtualTPMPolicy}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// permanentIdentifierSAN encodes a subjectAltName whose one otherName is
// the permanentIdentifier id (RFC 4043).
func permanentIdentifierSAN(t *testing.T, id string, assigner asn1.ObjectIdentifier) pkix.Extension {
	t.Helper()
	// A nil assigner is left out (the field is OPTIONAL).
	value, err := asn1.Marshal(struct {
		IdentifierValue string                `asn1:"utf8"`
		Assigner        asn1.ObjectIdentifier `asn1:"optional"`
	}{id, assigner})
	if err != nil {
		t.Fatal(err)
	}
	explicit, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: value})
	if err != nil {
		t.Fatal(err)
	}
	typeID, err := asn1.Marshal(oidPermanentIdentifier)
	if err != nil {
		t.Fatal(err)
	}
	otherName, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 0, IsCompound: true, Bytes: append(typeID, explicit...)})
	if err != nil {
		t.Fatal(err)
	}
	names, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: otherName})
	if err != nil {
		t.Fatal(err)
	}
	return pkix.Extension{Id: oidSubjectAltName, Value: names}
}

// akNamingEK issues a restricted AK under the tenant's ak-root whose
// permanentIdentifier names ek (the hex SHA-256 of its DER); a nil ek
// names nothing. virtual adds the virtual TPM policy to the AK.
func (w *rootClassWorld) akNamingEK(t *testing.T, ek *x509.Certificate, virtual bool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "attestation key naming its EK"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		Policies:     []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
	}
	if virtual {
		tmpl.Policies = append(tmpl.Policies, evidence.OIDVirtualTPMPolicy)
	}
	if ek != nil {
		sum := sha256.Sum256(ek.Raw)
		assigner := w.assigner
		if assigner == nil {
			assigner = testOIDTCGOnEKPermIDSha256
		}
		if w.noAssigner {
			assigner = nil
		}
		tmpl.ExtraExtensions = []pkix.Extension{permanentIdentifierSAN(t, hex.EncodeToString(sum[:]), assigner)}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, w.akCA.Certificate, &key.PublicKey, w.akCA.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	w.ak = &appraisaltest.AttestationKey{Certificate: cert, Key: key}
}

// quoteRequest is a genuine quote by the world's AK carrying ekPEM.
func (w *rootClassWorld) quoteRequest(t *testing.T, ekPEM []byte) *AppraiseQuoteRequest {
	t.Helper()
	nonce := []byte("root-class-nonce")
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
	if err != nil {
		t.Fatal(err)
	}
	return &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		EKCertificatePEM: ekPEM,
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             w.pcrs,
		ReferenceValues:  "golden",
	}
}

func (w *rootClassWorld) rootClassOf(t *testing.T, req *AppraiseQuoteRequest) claims.RootClass {
	t.Helper()
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified {
		t.Fatalf("the quote did not verify: %+v", result.Checks)
	}
	return result.RootClass
}

func pemOf(cert *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// The class comes from the certificates alone: the EK's chain and policy,
// tied to the AK by its permanentIdentifier. Nothing else in the request
// sets it, not even a root_class field in the request's JSON.
func TestRootClass_FromCertificatesOnly(t *testing.T) {
	w := newRootClassWorld(t)
	rows := []struct {
		name string
		ek   func() *x509.Certificate
		want claims.RootClass
	}{
		{"virtual", func() *x509.Certificate { return issueEK(t, w.intermediate, true) }, claims.RootVirtual},
		{"hardware-rooted", func() *x509.Certificate { return issueEK(t, w.manufacturer, false) }, claims.RootHardwareRooted},
		{"platform-rooted", func() *x509.Certificate { return issueEK(t, w.intermediate, false) }, claims.RootPlatformRooted},
		{"none", func() *x509.Certificate { return issueEK(t, w.stranger, false) }, ""},
	}
	for _, row := range rows {
		ek := row.ek()
		w.akNamingEK(t, ek, false)
		if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != row.want {
			t.Errorf("%s: root class = %q, want %q", row.name, got, row.want)
		}
	}

	// An EK the AK does not name gives no class, whatever it chains to.
	w.akNamingEK(t, issueEK(t, w.manufacturer, false), false)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(issueEK(t, w.manufacturer, false)))); got != "" {
		t.Errorf("an EK the AK does not name: root class = %q, want none", got)
	}

	// A root_class in the request is not read.
	w.akNamingEK(t, nil, false)
	raw, err := json.Marshal(w.quoteRequest(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	fields["root_class"] = string(claims.RootHardwareRooted)
	if raw, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}
	var claimed AppraiseQuoteRequest
	if err := json.Unmarshal(raw, &claimed); err != nil {
		t.Fatal(err)
	}
	if got := w.rootClassOf(t, &claimed); got != "" {
		t.Errorf("a request claiming root_class: root class = %q, want none", got)
	}
}

// The AK names its EK only by a permanent identifier whose assigner is
// tcg-on-ekPermIdSha256: one with no assigner, or another assigner, is not
// the EK's SHA-256 by definition and gives no class.
func TestRootClass_PermanentIdentifierNeedsTCGAssigner(t *testing.T) {
	w := newRootClassWorld(t)
	ek := issueEK(t, w.manufacturer, false)

	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != claims.RootHardwareRooted {
		t.Fatalf("tcg-on-ekPermIdSha256 assigner: root class = %q, want %q", got, claims.RootHardwareRooted)
	}

	w.noAssigner = true
	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != "" {
		t.Errorf("no assigner: root class = %q, want none", got)
	}

	w.noAssigner, w.assigner = false, asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1}
	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != "" {
		t.Errorf("another assigner: root class = %q, want none", got)
	}
}

// The virtual TPM policy is read first: on the AK or on the EK it makes the
// class virtual even when the EK chains to a manufacturer's root.
func TestRootClass_VirtualOIDWins(t *testing.T) {
	w := newRootClassWorld(t)

	ek := issueEK(t, w.manufacturer, false)
	w.akNamingEK(t, ek, true)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != claims.RootVirtual {
		t.Errorf("virtual AK, manufacturer EK: root class = %q, want virtual", got)
	}

	ek = issueEK(t, w.manufacturer, true)
	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != claims.RootVirtual {
		t.Errorf("virtual EK under the manufacturer: root class = %q, want virtual", got)
	}
}

// A plain AK certificate is not enough: with no EK certificate in the
// evidence the quote has no class, even when the AK names a manufacturer
// EK; and an AK that fails its check gives no class whatever EK it names.
func TestRootClass_NoEKNoClass(t *testing.T) {
	w := newRootClassWorld(t)

	ek := issueEK(t, w.manufacturer, false)
	w.akNamingEK(t, ek, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, nil)); got != "" {
		t.Errorf("no EK in the evidence: root class = %q, want none", got)
	}

	w.akNamingEK(t, nil, false)
	if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != "" {
		t.Errorf("an AK naming no EK: root class = %q, want none", got)
	}

	// An AK outside the tenant's ak-root.
	w.akNamingEK(t, ek, false)
	req := w.quoteRequest(t, pemOf(ek))
	if err := w.app.DeleteEndorsement(w.ctx, w.tenant, &DeleteEndorsementRequest{Name: "ak-ca"}); err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if result.RootClass != "" {
		t.Errorf("an AK with no anchor: root class = %q, want none", result.RootClass)
	}
}

// issueSigningLeaf issues a restricted signing certificate under ca, valid
// until notAfter and holding extensions, and returns it with its key.
func issueSigningLeaf(t *testing.T, ca *appraisaltest.Authority, notAfter time.Time, extensions ...pkix.Extension) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	// local-keygen-ok: stands in for a TPM-resident attestation key or an external signer's, made per test.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:    big.NewInt(time.Now().UnixNano()),
		Subject:         pkix.Name{CommonName: "signing leaf"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        notAfter,
		KeyUsage:        x509.KeyUsageDigitalSignature,
		Policies:        []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
		ExtraExtensions: extensions,
	}, ca.Certificate, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key
}

// TestVerifier_ClockGovernsValidity: certificates are judged at the
// Appraiser's clock. Past the end of the reference value signer's the
// baseline is absent; past the end of the attestation key's the evidence is
// forged.
func TestVerifier_ClockGovernsValidity(t *testing.T) {
	start := time.Now()
	short, long := start.Add(time.Hour), start.Add(12*time.Hour)
	for _, tc := range []struct {
		name          string
		signerEnd     time.Time
		akEnd         time.Time
		akCertificate AppraisalOutcome
		quote         AppraisalOutcome
		baseline      AppraisalOutcome
		cryptographic bool
	}{
		{"past the reference value signer", short, long, AppraisalPass, AppraisalPass, AppraisalAbsent, false},
		{"past the attestation key", long, short, AppraisalForged, AppraisalAbsent, AppraisalAbsent, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newVerifierWorld(t)
			w.signerCert, w.signerKey = issueSigningLeaf(t, w.rvCA, tc.signerEnd)
			akCert, akKey := issueSigningLeaf(t, w.akCA, tc.akEnd)
			w.ak = &appraisaltest.AttestationKey{Certificate: akCert, Key: akKey}
			var err error
			if w.corim, err = appraisaltest.SignCoRIM(w.pcrs, w.signerKey, []*x509.Certificate{w.signerCert}); err != nil {
				t.Fatal(err)
			}
			w.endorse(t)
			nonce := []byte("clock-nonce")

			WithClock(func() time.Time { return start.Add(30 * time.Minute) })(w.app)
			if result := w.appraise(t, w.pcrs, nonce, nonce); !result.Verified {
				t.Fatalf("while both certificates are valid: %+v, want verified", result.Checks)
			}

			WithClock(func() time.Time { return start.Add(2 * time.Hour) })(w.app)
			result := w.appraise(t, w.pcrs, nonce, nonce)
			if result.Verified || result.CryptographicFailure != tc.cryptographic {
				t.Fatalf("verified=%v cryptographic failure=%v, want false and %v (%+v)", result.Verified, result.CryptographicFailure, tc.cryptographic, result.Checks)
			}
			for check, want := range map[string]AppraisalOutcome{
				AppraisalCheckAKCertificate: tc.akCertificate,
				AppraisalCheckQuote:         tc.quote,
				AppraisalCheckBaseline:      tc.baseline,
			} {
				if got := outcomeOf(result, check); got != want {
					t.Errorf("%s = %s, want %s (%+v)", check, got, want, result.Checks)
				}
			}
		})
	}
}

// TestRootClass_AmbiguousPermanentIdentifier: an attestation key whose
// subjectAltName holds two permanent identifiers, or bytes after its name
// list, names no EK and has no root class.
func TestRootClass_AmbiguousPermanentIdentifier(t *testing.T) {
	w := newRootClassWorld(t)
	ek := issueEK(t, w.manufacturer, false)
	sum := sha256.Sum256(ek.Raw)
	named := permanentIdentifierSAN(t, hex.EncodeToString(sum[:]), testOIDTCGOnEKPermIDSha256)
	other := permanentIdentifierSAN(t, strings.Repeat("ab", sha256.Size), testOIDTCGOnEKPermIDSha256)

	joined := func(sans ...pkix.Extension) pkix.Extension {
		t.Helper()
		var names []byte
		for _, san := range sans {
			var list asn1.RawValue
			if _, err := asn1.Unmarshal(san.Value, &list); err != nil {
				t.Fatal(err)
			}
			names = append(names, list.Bytes...)
		}
		value, err := asn1.Marshal(asn1.RawValue{Class: asn1.ClassUniversal, Tag: asn1.TagSequence, IsCompound: true, Bytes: names})
		if err != nil {
			t.Fatal(err)
		}
		return pkix.Extension{Id: oidSubjectAltName, Value: value}
	}
	trailing := pkix.Extension{Id: oidSubjectAltName, Value: append(bytes.Clone(named.Value), 0x05, 0x00)}

	for _, tc := range []struct {
		name string
		san  pkix.Extension
		want claims.RootClass
	}{
		{"one identifier", joined(named), claims.RootHardwareRooted},
		{"the EK's twice", joined(named, named), ""},
		{"the EK's, then another", joined(named, other), ""},
		{"another, then the EK's", joined(other, named), ""},
		{"bytes after the name list", trailing, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, key := issueSigningLeaf(t, w.akCA, time.Now().Add(time.Hour), tc.san)
			w.ak = &appraisaltest.AttestationKey{Certificate: cert, Key: key}
			if got := w.rootClassOf(t, w.quoteRequest(t, pemOf(ek))); got != tc.want {
				t.Errorf("root class = %q, want %q", got, tc.want)
			}
		})
	}
}

// withResults gives the world's appraiser a results store and returns it.
func (w *verifierWorld) withResults(t *testing.T) *Results {
	t.Helper()
	results, err := NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	WithResults(results)(w.app)
	return results
}

// TestAppraiseQuote_InvalidPCRSetWithIMAList: 25 registers, one more than a
// bank holds, are a forged quote however valid the IMA list beside them, and
// the result is not recorded as the latest of the attestation key.
func TestAppraiseQuote_InvalidPCRSetWithIMAList(t *testing.T) {
	w := newIMAWorld(t, imaBoot())
	results := w.withResults(t)
	list, register10 := genuineIMAList()
	quoted := withPCR(evidence.IMAPCR, register10)
	nonce := []byte("invalid-pcr-set-nonce")
	quote, err := appraisaltest.SignQuote(w.ak, quoted, nonce)
	if err != nil {
		t.Fatal(err)
	}
	pcrs := make(map[uint32][]byte, maxQuotedPCRs+1)
	for idx := uint32(0); idx <= maxQuotedPCRs; idx++ {
		pcrs[idx] = make([]byte, sha256.Size)
	}
	for idx, value := range quoted {
		pcrs[idx] = value
	}
	if len(pcrs) != 25 {
		t.Fatalf("the request holds %d PCRs, want 25", len(pcrs))
	}
	request := func(pcrs map[uint32][]byte) *AttestationResult {
		t.Helper()
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
			AKCertificatePEM: w.ak.CertificatePEM(),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            nonce,
			PCRs:             pcrs,
			ReferenceValues:  "golden",
			IMALog:           list,
		})
		if err != nil {
			t.Fatalf("AppraiseQuote: %v", err)
		}
		return result
	}

	result := request(pcrs)
	if result.Verified || !result.CryptographicFailure || outcomeOf(result, AppraisalCheckQuote) != AppraisalForged {
		t.Fatalf("verified=%v checks=%+v, want a forged quote", result.Verified, result.Checks)
	}
	if check := findCheck(result, AppraisalCheckQuote); !strings.Contains(check.Reason, "25 PCR values") {
		t.Fatalf("quote reason = %q, want the number of PCRs", check.Reason)
	}
	if got := outcomeOf(result, AppraisalCheckIMALog); got != AppraisalAbsent {
		t.Fatalf("ima-log = %s, want absent: no quote anchors the list", got)
	}
	if rec, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM()); err != nil || found {
		t.Fatalf("Latest = %+v, %v, %v; want nothing recorded", rec, found, err)
	}

	// The same quote and list with the quoted registers alone verify and are
	// recorded: only the PCR set made the difference.
	if valid := request(quoted); !valid.Verified {
		t.Fatalf("the quoted registers alone: %+v, want verified", valid.Checks)
	}
	if _, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM()); err != nil || !found {
		t.Fatalf("Latest of the verified quote: found=%v err=%v", found, err)
	}
}

// changingLists is a platform trust-root store whose lists move on at every
// read of their positions; onRead runs at each.
type changingLists struct {
	plainLister
	reads  uint64
	onRead func(reads uint64)
}

func (c *changingLists) RootListPositions() ([]truststore.RootListPosition, error) {
	c.reads++
	if c.onRead != nil {
		c.onRead(c.reads)
	}
	return []truststore.RootListPosition{{Purpose: truststore.PurposeTPMManufacturer, Sequence: c.reads}}, nil
}

// TestVerifier_ListsChangingEveryRead: a verdict is never judged by trust
// lists that change at every read, and a cancelled context ends the reads.
func TestVerifier_ListsChangingEveryRead(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	appraise := func(ctx context.Context, lists *changingLists) error {
		t.Helper()
		w.withPlatformRoots(t, lists)
		result, err := w.app.AppraiseQuote(ctx, w.tenant, w.quoteRequest(t))
		if err == nil || result != nil {
			t.Fatalf("AppraiseQuote = %+v, %v; want an error and no result", result, err)
		}
		return err
	}
	newLists := func(onRead func(uint64)) *changingLists {
		return &changingLists{plainLister: plainLister{&platformRoots{}}, onRead: onRead}
	}

	lists := newLists(nil)
	err := appraise(w.ctx, lists)
	var storeErr *StoreError
	if !errors.As(err, &storeErr) || !strings.Contains(err.Error(), "changed during every read") {
		t.Fatalf("lists changing at every read: %v, want a *StoreError saying so", err)
	}
	if lists.reads != 2*maxPositionedReads {
		t.Fatalf("the positions were read %d times, want %d", lists.reads, 2*maxPositionedReads)
	}

	ctx, cancel := context.WithCancel(w.ctx)
	defer cancel()
	lists = newLists(func(reads uint64) {
		if reads == 2 {
			cancel()
		}
	})
	if err := appraise(ctx, lists); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled during the first read: %v, want context.Canceled", err)
	}
	if lists.reads != 2 {
		t.Fatalf("the positions were read %d times, want none after the cancel at 2", lists.reads)
	}
}

// TestAppraiseQuote_ConcurrentCalls: 16 appraisals at once each get a result
// ID of their own, and the verdict on their own evidence is what they are
// answered and what is kept and recorded.
func TestAppraiseQuote_ConcurrentCalls(t *testing.T) {
	const calls = 16
	w := newVerifierWorld(t)
	w.endorse(t)
	results := w.withResults(t)

	// Every call has its own attestation key, and every second one a
	// register that is not the reference's: a forged baseline, so a
	// cryptographic failure.
	requests := make([]*AppraiseQuoteRequest, calls)
	genuine := func(i int) bool { return i%2 == 0 }
	for i := range requests {
		ak, err := appraisaltest.IssueAttestationKey(w.akCA, true)
		if err != nil {
			t.Fatal(err)
		}
		w.ak = ak
		pcrs := w.pcrs
		if !genuine(i) {
			pcrs = map[uint32][]byte{0: w.pcrs[0], 4: w.pcrs[4], 7: bytes.Repeat([]byte{byte(i)}, sha256.Size)}
		}
		nonce := []byte{'n', byte(i)}
		quote, err := appraisaltest.SignQuote(ak, pcrs, nonce)
		if err != nil {
			t.Fatal(err)
		}
		requests[i] = &AppraiseQuoteRequest{
			AKCertificatePEM: ak.CertificatePEM(),
			Quote:            quote.Attest,
			Signature:        quote.Signature,
			Nonce:            nonce,
			PCRs:             pcrs,
			ReferenceValues:  "golden",
		}
	}

	answers := make([]*AttestationResult, calls)
	errs := make([]error, calls)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, req := range requests {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			answers[i], errs[i] = w.app.AppraiseQuote(w.ctx, w.tenant, req)
		}()
	}
	close(start)
	wg.Wait()

	callOf := make(map[string]int, calls)
	for i, answer := range answers {
		if errs[i] != nil {
			t.Fatalf("call %d: %v", i, errs[i])
		}
		if first, taken := callOf[answer.ID]; taken || answer.ID == "" {
			t.Fatalf("call %d has result ID %q, taken by call %d", i, answer.ID, first)
		}
		callOf[answer.ID] = i
		if answer.Verified != genuine(i) || answer.CryptographicFailure == genuine(i) {
			t.Errorf("call %d: verified=%v cryptographic failure=%v, want its own verdict %v, %v (%+v)",
				i, answer.Verified, answer.CryptographicFailure, genuine(i), !genuine(i), answer.Checks)
		}
		kept, found, err := results.Get(w.ctx, w.tenant, answer.ID)
		if err != nil || !found || kept.ID != answer.ID ||
			kept.Verified != genuine(i) || kept.CryptographicFailure == genuine(i) {
			t.Errorf("call %d: kept result = %+v, %v, %v; want its own", i, kept, found, err)
		}
		latest, found, err := results.Latest(w.ctx, w.tenant, requests[i].AKCertificatePEM)
		if err != nil || !found || latest.Result.ID != answer.ID ||
			latest.Result.Verified != genuine(i) || latest.Result.CryptographicFailure == genuine(i) {
			t.Errorf("call %d: latest of its attestation key = %+v, %v, %v; want result %s with its own verdict", i, latest, found, err, answer.ID)
		}
	}
}
