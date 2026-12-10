package selfdefence

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

func TestNewVerifierRefusesMissingConfig(t *testing.T) {
	if _, err := NewVerifier(VerifierConfig{Purpose: testPurpose}); !errors.Is(err, ErrNoRoots) {
		t.Fatalf("no roots: got %v, want ErrNoRoots", err)
	}
	if _, err := NewVerifier(VerifierConfig{Roots: rootsOf()}); !errors.Is(err, ErrNoPurpose) {
		t.Fatalf("no purpose: got %v, want ErrNoPurpose", err)
	}
}

func TestVerifyPolicyAcceptsTenantSignerThroughIntermediate(t *testing.T) {
	root := newTestCA(t, "root")
	// crypto/x509 encodes several OUs as one multi-valued RDN, a DER SET
	// whose values sort by encoding (shorter first): OU[0] is the first
	// value of the encoding, so the second OU here is the longer one.
	signer := root.intermediate(t, "issuing").signer(t, "tenant-a", "operations-team")
	v := newTestVerifier(t, rootsOf(root.cert))

	payload := []byte(`{"tenant":"tenant-a","response":"key-wipe"}`)
	p, err := v.VerifyPolicy("tenant-a", Artefact{Payload: payload, Signatures: []Signature{signer.sign(t, payload)}})
	if err != nil {
		t.Fatalf("VerifyPolicy: %v", err)
	}
	if p.Tenant() != "tenant-a" || p.Response() != ResponseKeyWipe {
		t.Fatalf("policy = %q/%q, want tenant-a/key-wipe", p.Tenant(), p.Response())
	}
	if len(p.Signers()) != 1 || p.Signers()[0].Certificate != signer.chain[0] {
		t.Fatalf("signers = %+v, want the leaf", p.Signers())
	}
}

func TestVerifyPolicyDefaultsToLockdown(t *testing.T) {
	root := newTestCA(t, "root")
	signer := root.signer(t, "tenant-a")
	v := newTestVerifier(t, rootsOf(root.cert))

	payload := []byte(`{"tenant":"tenant-a"}`)
	p, err := v.VerifyPolicy("tenant-a", Artefact{Payload: payload, Signatures: []Signature{signer.sign(t, payload)}})
	if err != nil {
		t.Fatalf("VerifyPolicy: %v", err)
	}
	if p.Response() != ResponseLockdown {
		t.Fatalf("response = %q, want lockdown", p.Response())
	}
}

func TestVerifyPolicyAcceptsEd25519Signer(t *testing.T) {
	root := newTestCA(t, "root")
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer := root.certify(t, key, testNow.Add(time.Hour), "tenant-a")
	v := newTestVerifier(t, rootsOf(root.cert))

	payload := []byte(`{"tenant":"tenant-a","response":"lockdown"}`)
	if _, err := v.VerifyPolicy("tenant-a", Artefact{Payload: payload, Signatures: []Signature{signer.sign(t, payload)}}); err != nil {
		t.Fatalf("VerifyPolicy: %v", err)
	}
}

// TestVerifyArtefactCustomScript: a custom script is a tenant-signed
// artefact verified the same way as a policy.
func TestVerifyArtefactCustomScript(t *testing.T) {
	root := newTestCA(t, "root")
	a1 := root.signer(t, "tenant-a")
	a2 := root.signer(t, "tenant-a")
	v := newTestVerifier(t, rootsOf(root.cert))

	script := []byte("#!/bin/sh\nexit 0\n")
	signers, err := v.VerifyArtefact("tenant-a", Artefact{Payload: script, Signatures: []Signature{a1.sign(t, script), a2.sign(t, script)}})
	if err != nil {
		t.Fatalf("VerifyArtefact: %v", err)
	}
	if len(signers) != 2 || signers[0].KeyID == signers[1].KeyID {
		t.Fatalf("signers = %+v, want two distinct", signers)
	}
}

func TestVerifyRefusals(t *testing.T) {
	root := newTestCA(t, "root")
	other := newTestCA(t, "other-root")
	good := root.signer(t, "tenant-a")
	payload := []byte(`{"tenant":"tenant-a"}`)
	goodSig := good.sign(t, payload)

	wrongOU := root.signer(t, "tenant-b")
	noOU := root.signer(t)
	ouNotFirst := root.signer(t, "ops", "tenant-a")
	untrusted := other.signer(t, "tenant-a")
	expired := root.certify(t, good.key, testNow.Add(-time.Minute), "tenant-a")

	tampered := goodSig
	tampered.Value = append([]byte(nil), goodSig.Value...)
	tampered.Value[len(tampered.Value)-1] ^= 0xff

	unknownAlg := goodSig
	unknownAlg.Algorithm = x509.UnknownSignatureAlgorithm

	noChain := goodSig
	noChain.Chain = nil

	otherTenantPayload := []byte(`{"tenant":"tenant-b"}`)
	unknownResponse := []byte(`{"tenant":"tenant-a","response":"self-destruct"}`)
	unknownField := []byte(`{"tenant":"tenant-a","script":"rm -rf /"}`)
	noTenant := []byte(`{"response":"lockdown"}`)

	var signerErr *SignerError
	tests := []struct {
		name     string
		tenant   string
		roots    *fakeRoots
		artefact Artefact
		check    func(error) bool
	}{
		{"unsigned", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload}, is(ErrUnsigned)},
		{"empty tenant", "", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{goodSig}}, is(ErrNoTenant)},
		{"OU of another tenant", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{wrongOU.sign(t, payload)}}, as(&signerErr)},
		{"no OU", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{noOU.sign(t, payload)}}, as(&signerErr)},
		{"tenant OU not first", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{ouNotFirst.sign(t, payload)}}, as(&signerErr)},
		{"root not in store", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{untrusted.sign(t, payload)}}, is(ErrUntrustedSigner)},
		{"root under another purpose", "tenant-a", &fakeRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{truststore.PurposeImageSigner: {root.cert}}}, Artefact{Payload: payload, Signatures: []Signature{goodSig}}, is(ErrUntrustedSigner)},
		{"expired signer", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{expired.sign(t, payload)}}, is(ErrUntrustedSigner)},
		{"no certificate", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{noChain}}, is(ErrUntrustedSigner)},
		{"tampered signature", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{tampered}}, is(ErrBadSignature)},
		{"unknown algorithm", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{unknownAlg}}, is(ErrBadSignature)},
		{"payload changed after signing", "tenant-a", rootsOf(root.cert), Artefact{Payload: []byte(`{"tenant":"tenant-a","response":"key-wipe"}`), Signatures: []Signature{goodSig}}, is(ErrBadSignature)},
		{"one bad signature among good", "tenant-a", rootsOf(root.cert), Artefact{Payload: payload, Signatures: []Signature{goodSig, wrongOU.sign(t, payload)}}, as(&signerErr)},
		{"store error", "tenant-a", &fakeRoots{err: errStore}, Artefact{Payload: payload, Signatures: []Signature{goodSig}}, is(errStore)},
		{"policy names another tenant", "tenant-a", rootsOf(root.cert), Artefact{Payload: otherTenantPayload, Signatures: []Signature{good.sign(t, otherTenantPayload)}}, is(ErrTenantMismatch)},
		{"unknown response", "tenant-a", rootsOf(root.cert), Artefact{Payload: unknownResponse, Signatures: []Signature{good.sign(t, unknownResponse)}}, is(ErrUnknownResponse)},
		{"unknown field", "tenant-a", rootsOf(root.cert), Artefact{Payload: unknownField, Signatures: []Signature{good.sign(t, unknownField)}}, is(ErrMalformedPolicy)},
		{"policy without tenant", "tenant-a", rootsOf(root.cert), Artefact{Payload: noTenant, Signatures: []Signature{good.sign(t, noTenant)}}, is(ErrMalformedPolicy)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := newTestVerifier(t, tt.roots)
			p, err := v.VerifyPolicy(tt.tenant, tt.artefact)
			if p != nil || !tt.check(err) {
				t.Fatalf("VerifyPolicy = %v, %v; want typed refusal", p, err)
			}
		})
	}
}

func TestSignerErrorNamesTheOU(t *testing.T) {
	root := newTestCA(t, "root")
	wrongOU := root.signer(t, "tenant-b")
	payload := []byte(`{"tenant":"tenant-a"}`)
	v := newTestVerifier(t, rootsOf(root.cert))

	_, err := v.VerifyArtefact("tenant-a", Artefact{Payload: payload, Signatures: []Signature{wrongOU.sign(t, payload)}})
	var se *SignerError
	if !errors.As(err, &se) || se.Tenant != "tenant-a" || se.OU != "tenant-b" {
		t.Fatalf("err = %v, want SignerError tenant-a/tenant-b", err)
	}
}

var errStore = errors.New("store down")

func is(target error) func(error) bool {
	return func(err error) bool { return errors.Is(err, target) }
}

func as(target any) func(error) bool {
	return func(err error) bool { return err != nil && errors.As(err, target) }
}
