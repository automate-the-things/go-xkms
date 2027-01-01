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

package register

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"testing"
	"time"

	gotpm "github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var errFault = errors.New("device fault")

// fakeTPM is a TPM with one SHA-256 bank whose answers a test can change.
type fakeTPM struct {
	pcrs  [24][32]byte
	attrs *types.KeyAttributes

	// cert is the attestation key's certificate; nil is a key without one.
	cert *x509.Certificate
	// signer signs the quotes; nil leaves a signature that verifies under no
	// key.
	signer *ecdsa.PrivateKey

	attrsErr, extendErr, readErr, quoteErr, certErr error
	// banks replaces the banks ReadPCRs returns.
	banks []tpm2.PCRBank
	// race is how many quotes lose a race with another process's extend.
	race int
	// edit changes a quote before it is returned.
	edit func(*tpm2.Quote)
	// selected and nonce replace what the quote signs.
	selected []uint
	bank     gotpm.TPMAlgID

	quotes  int
	extends []string
}

func newFakeTPM() *fakeTPM {
	return &fakeTPM{
		attrs: &types.KeyAttributes{TPMAttributes: &types.TPMAttributes{HashAlg: gotpm.TPMAlgSHA256}},
		bank:  gotpm.TPMAlgSHA256,
	}
}

func (f *fakeTPM) IAKAttributes() (*types.KeyAttributes, error) { return f.attrs, f.attrsErr }

func (f *fakeTPM) IAKCertificate() (*x509.Certificate, error) {
	if f.certErr != nil {
		return nil, f.certErr
	}
	if f.cert == nil {
		return nil, tpm2.ErrIAKCertNotFound
	}
	return f.cert, nil
}

// certify returns a certificate over key.
func certify(t *testing.T, key crypto.PublicKey) *x509.Certificate {
	t.Helper()
	_, issuer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key, issuer)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return cert
}

// newSigner returns an attestation key.
func newSigner(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return key
}

// enrol gives the fake an attestation key and returns a certificate over it.
func (f *fakeTPM) enrol(t *testing.T) *x509.Certificate {
	t.Helper()
	f.signer = newSigner(t)
	var err error
	if f.attrs.TPMAttributes.PublicKeyBytes, err = x509.MarshalPKIXPublicKey(&f.signer.PublicKey); err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	f.cert = certify(t, &f.signer.PublicKey)
	return f.cert
}

func (f *fakeTPM) extend(pcr int, data []byte) {
	digest := sha256.Sum256(data)
	f.pcrs[pcr] = sha256.Sum256(append(f.pcrs[pcr][:], digest[:]...))
}

func (f *fakeTPM) ExtendPCR(pcr int, hashAlg string, data []byte) error {
	if f.extendErr != nil {
		return f.extendErr
	}
	f.extends = append(f.extends, hashAlg)
	f.extend(pcr, data)
	return nil
}

func (f *fakeTPM) ReadPCRs(pcrs []uint) ([]tpm2.PCRBank, error) {
	if f.readErr != nil {
		return nil, f.readErr
	}
	if f.banks != nil {
		return f.banks, nil
	}
	bank := tpm2.PCRBank{Algorithm: "SHA256"}
	for _, pcr := range pcrs {
		bank.PCRs = append(bank.PCRs, tpm2.PCR{ID: int32(pcr), Value: bytes.Clone(f.pcrs[pcr][:])}) // #nosec G115 -- a PCR index
	}
	return []tpm2.PCRBank{{Algorithm: "SHA1"}, bank}, nil
}

func (f *fakeTPM) Quote(pcrs []uint, nonce []byte) (tpm2.Quote, error) {
	f.quotes++
	if f.quoteErr != nil {
		return tpm2.Quote{}, f.quoteErr
	}
	selected := pcrs
	if f.selected != nil {
		selected = f.selected
	}
	h := sha256.New()
	for _, pcr := range selected {
		h.Write(f.pcrs[pcr][:])
	}
	attest := gotpm.Marshal(gotpm.TPMSAttest{
		Magic:     gotpm.TPMGeneratedValue,
		Type:      gotpm.TPMSTAttestQuote,
		ExtraData: gotpm.TPM2BData{Buffer: nonce},
		Attested: gotpm.NewTPMUAttest(gotpm.TPMSTAttestQuote, &gotpm.TPMSQuoteInfo{
			PCRSelect: gotpm.TPMLPCRSelection{PCRSelections: []gotpm.TPMSPCRSelection{{
				Hash: f.bank, PCRSelect: gotpm.PCClientCompatible.PCRs(selected...),
			}}},
			PCRDigest: gotpm.TPM2BDigest{Buffer: h.Sum(nil)},
		}),
	})
	if f.race > 0 {
		f.race--
		f.extend(int(pcrs[0]), []byte("another process"))
	}
	banks, err := f.ReadPCRs(pcrs)
	if err != nil {
		return tpm2.Quote{}, err
	}
	encoded, err := tpm2.EncodePCRs(banks)
	if err != nil {
		return tpm2.Quote{}, err
	}
	signature := []byte("signature")
	if f.signer != nil {
		digest := sha256.Sum256(attest)
		if signature, err = ecdsa.SignASN1(rand.Reader, f.signer, digest[:]); err != nil {
			return tpm2.Quote{}, err
		}
	}
	q := tpm2.Quote{Quoted: attest, Signature: signature, Nonce: nonce, PCRs: encoded, EventLog: []byte("log")}
	if f.edit != nil {
		f.edit(&q)
	}
	return q, nil
}

func openFake(t *testing.T, f *fakeTPM) Register {
	t.Helper()
	b, err := NewTPMBackend(TPMConfig{Device: f, PCR: 14, AlsoQuoted: []uint{7, 0}})
	if err != nil {
		t.Fatalf("NewTPMBackend: %v", err)
	}
	r := NewRegistry()
	if err := r.Register(b); err != nil {
		t.Fatalf("Register: %v", err)
	}
	reg, err := r.Open(t.Context(), ClassTPM)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	return reg
}

func TestTPM_ConfigRefusals(t *testing.T) {
	f := newFakeTPM()
	for name, cfg := range map[string]TPMConfig{
		"no device":           {PCR: 14},
		"debug PCR":           {Device: f, PCR: 16},
		"dynamic launch PCR":  {Device: f, PCR: 17},
		"application PCR":     {Device: f, PCR: 23},
		"PCR out of range":    {Device: f, PCR: 24},
		"quoted out of range": {Device: f, PCR: 14, AlsoQuoted: []uint{24}},
		"register twice":      {Device: f, PCR: 14, AlsoQuoted: []uint{0, 14}},
		"quoted twice":        {Device: f, PCR: 14, AlsoQuoted: []uint{0, 0}},
	} {
		t.Run(name, func(t *testing.T) {
			b, err := NewTPMBackend(cfg)
			requireRefusal(t, err, ClassTPM, ErrInvalidConfig)
			if b != nil {
				t.Fatal("a refused configuration gave a backend")
			}
		})
	}
	if _, err := NewTPMBackend(TPMConfig{Device: f, PCR: lastStaticPCR}); err != nil {
		t.Fatalf("PCR %d refused: %v", lastStaticPCR, err)
	}
}

// TestTPM_NoClassOrBoundaryFromTheCaller proves a caller has no way to give
// the backend a class or a boundary: the configuration has no field of those
// types and the interface no method that takes one.
func TestTPM_NoClassOrBoundaryFromTheCaller(t *testing.T) {
	labels := []reflect.Type{reflect.TypeFor[Class](), reflect.TypeFor[Boundary](), reflect.TypeFor[Owner]()}
	cfg := reflect.TypeFor[TPMConfig]()
	for i := range cfg.NumField() {
		if slices.Contains(labels, cfg.Field(i).Type) || cfg.Field(i).Name == "Class" || cfg.Field(i).Name == "Boundary" {
			t.Errorf("TPMConfig.%s lets a caller set a label", cfg.Field(i).Name)
		}
	}
	for _, iface := range []reflect.Type{reflect.TypeFor[Register](), reflect.TypeFor[Backend]()} {
		for i := range iface.NumMethod() {
			m := iface.Method(i)
			for j := range m.Type.NumIn() {
				if slices.Contains(labels, m.Type.In(j)) {
					t.Errorf("%s.%s takes a label", iface.Name(), m.Name)
				}
			}
		}
	}
}

func TestTPM_OpenRefusals(t *testing.T) {
	keyOver := func(alg gotpm.TPMAlgID) *types.KeyAttributes {
		return &types.KeyAttributes{TPMAttributes: &types.TPMAttributes{HashAlg: alg}}
	}
	for name, tc := range map[string]struct {
		set  func(*fakeTPM)
		want error
	}{
		"attestation key unreadable": {func(f *fakeTPM) { f.attrsErr = errFault }, errFault},
		"no attestation key":         {func(f *fakeTPM) { f.attrs = nil }, ErrDevice},
		"no TPM attributes":          {func(f *fakeTPM) { f.attrs = &types.KeyAttributes{} }, ErrDevice},
		"SHA-1 key":                  {func(f *fakeTPM) { f.attrs = keyOver(gotpm.TPMAlgSHA1) }, ErrUnknownBank},
		"no hash":                    {func(f *fakeTPM) { f.attrs = keyOver(0) }, ErrUnknownBank},
		"bank not on the TPM":        {func(f *fakeTPM) { f.attrs = keyOver(gotpm.TPMAlgSHA384) }, ErrUnknownBank},
		"PCR unreadable":             {func(f *fakeTPM) { f.readErr = errFault }, errFault},
		"PCR not reported":           {func(f *fakeTPM) { f.banks = []tpm2.PCRBank{{Algorithm: "SHA256"}} }, ErrDevice},
		"short value": {func(f *fakeTPM) {
			f.banks = []tpm2.PCRBank{{Algorithm: "SHA256", PCRs: []tpm2.PCR{{ID: 14, Value: []byte{1}}}}}
		}, ErrDevice},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTPM()
			tc.set(f)
			b, err := NewTPMBackend(TPMConfig{Device: f, PCR: 14})
			if err != nil {
				t.Fatalf("NewTPMBackend: %v", err)
			}
			reg, err := b.Open(t.Context())
			requireRefusal(t, err, ClassTPM, tc.want)
			if reg != nil {
				t.Fatal("a refused open gave a register")
			}
		})
	}
}

func TestTPM_ExtendAndRead(t *testing.T) {
	f := newFakeTPM()
	reg := openFake(t, f)
	if got := reg.Banks(); !slices.Equal(got, []crypto.Hash{crypto.SHA256}) {
		t.Fatalf("Banks = %v, want SHA-256", got)
	}
	if err := reg.Extend(t.Context(), []byte("launch")); err != nil {
		t.Fatalf("Extend: %v", err)
	}
	if !slices.Equal(f.extends, []string{"sha256"}) {
		t.Fatalf("extended banks %v, want sha256 once", f.extends)
	}
	got, err := reg.Read(t.Context(), crypto.SHA256)
	if err != nil || !bytes.Equal(got, f.pcrs[14][:]) || bytes.Equal(got, make([]byte, 32)) {
		t.Fatalf("Read = %x, %v, want the extended PCR %x", got, err, f.pcrs[14])
	}

	_, err = reg.Read(t.Context(), crypto.SHA1)
	requireRefusal(t, err, ClassTPM, ErrUnknownBank)
	requireRefusal(t, reg.Extend(t.Context(), nil), ClassTPM, ErrNoData)
	f.extendErr, f.readErr = errFault, errFault
	requireRefusal(t, reg.Extend(t.Context(), []byte("x")), ClassTPM, errFault)
	_, err = reg.Read(t.Context(), crypto.SHA256)
	requireRefusal(t, err, ClassTPM, errFault)
}

func TestTPM_CancelledContextTouchesNothing(t *testing.T) {
	f := newFakeTPM()
	reg := openFake(t, f)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	requireRefusal(t, reg.Extend(ctx, []byte("x")), ClassTPM, context.Canceled)
	_, err := reg.Read(ctx, crypto.SHA256)
	requireRefusal(t, err, ClassTPM, context.Canceled)
	_, err = reg.Evidence(ctx, []byte("nonce"))
	requireRefusal(t, err, ClassTPM, context.Canceled)
	b, err := NewTPMBackend(TPMConfig{Device: f, PCR: 14})
	if err != nil {
		t.Fatalf("NewTPMBackend: %v", err)
	}
	_, err = b.Open(ctx)
	requireRefusal(t, err, ClassTPM, context.Canceled)
	if len(f.extends) != 0 || f.quotes != 0 {
		t.Fatalf("the TPM was driven: %d extends, %d quotes", len(f.extends), f.quotes)
	}
}

func TestTPM_EvidenceCarriesTheQuotedValues(t *testing.T) {
	f := newFakeTPM()
	reg := openFake(t, f)
	ev, err := reg.Evidence(t.Context(), []byte("nonce"))
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if ev.Class != ClassTPM || ev.Boundary != (Boundary{Owner: OwnerHost}) || ev.Format != "tpm" || ev.Bank != crypto.SHA256 {
		t.Fatalf("evidence is labelled %q %+v %q %v", ev.Class, ev.Boundary, ev.Format, ev.Bank)
	}
	if len(ev.Values) != 3 || ev.Values[0] == nil || ev.Values[7] == nil || !bytes.Equal(ev.Values[14], f.pcrs[14][:]) {
		t.Fatalf("Values = %v, want PCR 0, 7 and 14", ev.Values)
	}
	if string(ev.Signature) != "signature" || string(ev.EventLog) != "log" {
		t.Fatalf("signature %q, event log %q", ev.Signature, ev.EventLog)
	}
	if ev.Index == nil || *ev.Index != 14 {
		t.Fatalf("Index = %v, want 14, the register among the quoted PCRs", ev.Index)
	}
}

// TestTPM_EvidenceOfAnUnquotedRegister proves a register whose PCR is not
// among the quoted ones gives a refusal and no evidence.
func TestTPM_EvidenceOfAnUnquotedRegister(t *testing.T) {
	reg := &tpmRegister{device: newFakeTPM(), pcr: 14, quoted: []uint{0, 7}, bank: crypto.SHA256}
	ev, err := reg.Evidence(t.Context(), []byte("nonce"))
	requireRefusal(t, err, ClassTPM, ErrEvidence)
	if ev != nil {
		t.Fatal("a refused quote gave evidence")
	}
}

func TestTPM_EvidenceCarriesTheKeysCertificate(t *testing.T) {
	f := newFakeTPM()
	reg := openFake(t, f)
	// A certificate issued after the register was opened is carried.
	cert := f.enrol(t)
	ev, err := reg.Evidence(t.Context(), []byte("nonce"))
	if err != nil {
		t.Fatalf("Evidence: %v", err)
	}
	if len(ev.Certificates) != 1 || !bytes.Equal(ev.Certificates[0], cert.Raw) {
		t.Fatalf("Certificates = %x, want the attestation key's", ev.Certificates)
	}
}

func TestTPM_EvidenceOfAKeyWithoutACertificate(t *testing.T) {
	for name, certErr := range map[string]error{
		"not issued":           tpm2.ErrIAKCertNotFound,
		"NV index not defined": &errs.Joined{Lead: tpm2.ErrIAKCertNotFound, Cause: gotpm.TPMRCHandle},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTPM()
			f.certErr = certErr
			ev, err := openFake(t, f).Evidence(t.Context(), []byte("nonce"))
			if err != nil {
				t.Fatalf("Evidence: %v", err)
			}
			if len(ev.Certificates) != 0 {
				t.Fatalf("Certificates = %x, want none", ev.Certificates)
			}
		})
	}
}

// TestTPM_EvidenceCertificateIsJudgedByTheQuote proves the certificate is
// compared with the key that signed, not with a later description of it.
func TestTPM_EvidenceCertificateIsJudgedByTheQuote(t *testing.T) {
	for name, set := range map[string]func(*fakeTPM){
		"key unreadable":     func(f *fakeTPM) { f.attrsErr = errFault },
		"no key":             func(f *fakeTPM) { f.attrs = nil },
		"key does not parse": func(f *fakeTPM) { f.attrs.TPMAttributes.PublicKeyBytes = nil },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTPM()
			cert := f.enrol(t)
			reg := openFake(t, f)
			set(f)
			ev, err := reg.Evidence(t.Context(), []byte("nonce"))
			if err != nil {
				t.Fatalf("Evidence: %v", err)
			}
			if len(ev.Certificates) != 1 || !bytes.Equal(ev.Certificates[0], cert.Raw) {
				t.Fatalf("Certificates = %x, want the signing key's", ev.Certificates)
			}
		})
	}
}

func TestTPM_EvidenceCertificateRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*testing.T, *fakeTPM)
		want error
	}{
		"certificate unreadable": {func(_ *testing.T, f *fakeTPM) { f.certErr = errFault }, errFault},
		"certificate of another key": {func(t *testing.T, f *fakeTPM) {
			other := f.enrol(t)
			f.enrol(t)
			f.cert = other
		}, ErrEvidence},
		// The certificate matches the attributes the device reports.
		"another key signed the quote": {func(t *testing.T, f *fakeTPM) { f.signer = newSigner(t) }, evidence.ErrForged},
		"the DER is of another key": {func(t *testing.T, f *fakeTPM) {
			f.cert.Raw = certify(t, &newSigner(t).PublicKey).Raw
		}, evidence.ErrForged},
		"the DER does not parse": {func(_ *testing.T, f *fakeTPM) { f.cert.Raw = nil }, ErrEvidence},
		"no store":               {func(_ *testing.T, f *fakeTPM) { f.certErr = tpm2.ErrCertStoreNotConfigured }, tpm2.ErrCertStoreNotConfigured},
		"handle refused": {func(_ *testing.T, f *fakeTPM) {
			f.certErr = fmt.Errorf("read the certificate: %w", gotpm.TPMRCHandle)
		}, gotpm.TPMRCHandle},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTPM()
			f.enrol(t)
			reg := openFake(t, f)
			tc.set(t, f)
			ev, err := reg.Evidence(t.Context(), []byte("nonce"))
			requireRefusal(t, err, ClassTPM, tc.want)
			if ev != nil {
				t.Fatal("refused evidence was returned")
			}
		})
	}
}

func TestTPM_EvidenceQuotesAgainAfterARace(t *testing.T) {
	f := newFakeTPM()
	reg := openFake(t, f)
	f.race = quoteAttempts - 1
	if _, err := reg.Evidence(t.Context(), []byte("nonce")); err != nil {
		t.Fatalf("Evidence after %d lost races: %v", quoteAttempts-1, err)
	}
	if f.quotes != quoteAttempts {
		t.Fatalf("%d quotes, want %d", f.quotes, quoteAttempts)
	}
	f.race = quoteAttempts
	ev, err := reg.Evidence(t.Context(), []byte("nonce"))
	requireRefusal(t, err, ClassTPM, ErrEvidence)
	if ev != nil {
		t.Fatal("unbound values were returned")
	}
}

func TestTPM_EvidenceRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*fakeTPM)
		want error
	}{
		"device fault":   {func(f *fakeTPM) { f.quoteErr = errFault }, errFault},
		"not a quote":    {func(f *fakeTPM) { f.edit = func(q *tpm2.Quote) { q.Quoted = []byte("x") } }, ErrEvidence},
		"unsigned":       {func(f *fakeTPM) { f.edit = func(q *tpm2.Quote) { q.Signature = nil } }, ErrEvidence},
		"values garbled": {func(f *fakeTPM) { f.edit = func(q *tpm2.Quote) { q.PCRs = []byte("x") } }, ErrEvidence},
		"another bank":   {func(f *fakeTPM) { f.bank = gotpm.TPMAlgSHA384 }, ErrEvidence},
		"another PCR":    {func(f *fakeTPM) { f.selected = []uint{0, 7, 15} }, ErrEvidence},
		"fewer PCRs":     {func(f *fakeTPM) { f.selected = []uint{0, 7} }, ErrEvidence},
		"another nonce": {func(f *fakeTPM) {
			f.edit = func(q *tpm2.Quote) {
				f.edit = nil
				other, err := f.Quote([]uint{0, 7, 14}, []byte("stale"))
				if err != nil {
					panic(err)
				}
				*q = other
			}
		}, ErrEvidence},
		"bank missing": {func(f *fakeTPM) {
			f.banks = []tpm2.PCRBank{{Algorithm: "SHA1", PCRs: []tpm2.PCR{{ID: 14, Value: make([]byte, 20)}}}}
		}, ErrUnknownBank},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFakeTPM()
			reg := openFake(t, f)
			tc.set(f)
			ev, err := reg.Evidence(t.Context(), []byte("nonce"))
			requireRefusal(t, err, ClassTPM, tc.want)
			if ev != nil {
				t.Fatal("refused evidence was returned")
			}
		})
	}
	f := newFakeTPM()
	_, err := openFake(t, f).Evidence(t.Context(), nil)
	requireRefusal(t, err, ClassTPM, ErrNoNonce)
	if f.quotes != 0 {
		t.Fatal("the TPM quoted without a nonce")
	}
}
