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

package seedsign

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/image"
)

func TestVerify_OneByteChanged(t *testing.T) {
	key := ecKey(t, elliptic.P384())
	v := newVerifier(t, key.Public(), "ECDSA-SHA384")
	envelope := signSeed(t, key, "ECDSA-SHA384", testRef)
	refused := func(what string, at int, change func(*Envelope)) {
		t.Helper()
		var env Envelope
		if err := json.Unmarshal(envelope, &env); err != nil {
			t.Fatal(err)
		}
		change(&env)
		data, err := json.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		if payload, err := v.Verify(context.Background(), data); err == nil || payload != nil {
			t.Errorf("%s byte %d changed: Verify = %q, %v", what, at, payload, err)
		}
	}
	env, err := Unmarshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	for i := range env.Payload {
		refused("payload", i, func(e *Envelope) { e.Payload[i] ^= 1 })
	}
	for i := range env.Signatures[0].Sig {
		refused("signature", i, func(e *Envelope) { e.Signatures[0].Sig[i] ^= 1 })
	}
	for i := range env.PayloadType {
		refused("payloadType", i, func(e *Envelope) {
			b := []byte(e.PayloadType)
			b[i] ^= 1
			e.PayloadType = string(b)
		})
	}
}

func TestVerify_SignedByAnotherKey(t *testing.T) {
	v := newVerifier(t, ecKey(t, elliptic.P384()).Public(), "ECDSA-SHA384")
	other := ecKey(t, elliptic.P384())
	for _, ref := range []KeyRef{testRef, {ID: "other", Version: 1}, {ID: testRef.ID, Version: testRef.Version + 1}} {
		if _, err := v.Verify(context.Background(), signSeed(t, other, "ECDSA-SHA384", ref)); !errors.Is(err, ErrNoPinnedSignature) {
			t.Errorf("keyid %s: Verify = %v, want ErrNoPinnedSignature", ref, err)
		}
	}
}

func TestVerify_OnePinnedSignatureIsEnough(t *testing.T) {
	key := ecKey(t, elliptic.P384())
	env, err := Unmarshal(signSeed(t, key, "ECDSA-SHA384", testRef))
	if err != nil {
		t.Fatal(err)
	}
	env.Signatures = append([]Signature{{KeyID: "no version", Sig: []byte{1}}, {KeyID: "other@1", Sig: []byte{1}}}, env.Signatures...)
	data, err := Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newVerifier(t, key.Public(), "ECDSA-SHA384").Verify(context.Background(), data); err != nil {
		t.Errorf("Verify = %v", err)
	}
}

func TestVerify_SchemeOutsidePolicyRefusedThoughSignatureVerifies(t *testing.T) {
	key := ecKey(t, elliptic.P256())
	envelope := signSeed(t, key, "ECDSA-SHA256", testRef)
	if _, err := newVerifier(t, key.Public(), "ECDSA-SHA256").Verify(context.Background(), envelope); err != nil {
		t.Fatalf("the seed does not verify where its scheme is allowed: %v", err)
	}
	if _, err := newVerifier(t, key.Public(), "ECDSA-SHA384").Verify(context.Background(), envelope); !errors.Is(err, ErrSchemeRefused) {
		t.Errorf("Verify = %v, want ErrSchemeRefused", err)
	}
}

func TestVerify_SchemeDoesNotFitPinnedKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	envelope := signSeed(t, ecKey(t, elliptic.P384()), "ECDSA-SHA384", testRef)
	if _, err := newVerifier(t, pub, "ECDSA-SHA384", "Ed25519").Verify(context.Background(), envelope); !errors.Is(err, ErrSchemeKeyMismatch) {
		t.Errorf("Verify = %v, want ErrSchemeKeyMismatch", err)
	}
}

func TestVerify_PayloadWithoutScheme(t *testing.T) {
	key := ecKey(t, elliptic.P384())
	payload := []byte(testDocument)
	sig, err := signWith(key)(context.Background(), image.PAE(PayloadType, payload), "ECDSA-SHA384")
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := Marshal(&Envelope{PayloadType: PayloadType, Payload: payload, Signatures: []Signature{{KeyID: testRef.String(), Sig: sig}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newVerifier(t, key.Public(), "ECDSA-SHA384").Verify(context.Background(), envelope); !errors.Is(err, ErrSchemeMismatch) {
		t.Errorf("Verify = %v, want ErrSchemeMismatch", err)
	}
}

func TestVerify_HybridAndMLDSANamesRefused(t *testing.T) {
	key := ecKey(t, elliptic.P384())
	names := []cryptoagility.Name{"ECDSA-SHA384+ML-DSA-65", "ML-DSA-65"}
	v := newVerifier(t, key.Public(), names...)
	pae := image.PAE(PayloadType, []byte(testDocument))
	sig, err := signWith(key)(context.Background(), pae, "ECDSA-SHA384")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		err := v.VerifyPAE(context.Background(), string(name), pae, []Signature{{KeyID: testRef.String(), Sig: sig}})
		if !errors.Is(err, ErrSchemeRefused) {
			t.Errorf("%s: VerifyPAE = %v, want ErrSchemeRefused", name, err)
		}
	}
}

func TestVerifyPAE_Refusals(t *testing.T) {
	key := ecKey(t, elliptic.P384())
	v := newVerifier(t, key.Public(), "ECDSA-SHA384")
	signed := func(pae []byte) []Signature {
		sig, err := signWith(key)(context.Background(), pae, "ECDSA-SHA384")
		if err != nil {
			t.Fatal(err)
		}
		return []Signature{{KeyID: testRef.String(), Sig: sig}}
	}
	seed := image.PAE(PayloadType, []byte(testDocument))
	other := image.PAE("application/vnd.in-toto+json", []byte(testDocument))
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if err := v.VerifyPAE(context.Background(), "ECDSA-SHA384", seed, signed(seed)); err != nil {
		t.Fatalf("VerifyPAE = %v", err)
	}
	for name, tc := range map[string]struct {
		ctx  context.Context
		v    *Verifier
		pae  []byte
		sigs []Signature
		want error
	}{
		"no signatures":        {context.Background(), v, seed, nil, ErrNoPinnedSignature},
		"another payload type": {context.Background(), v, other, signed(other), ErrInvalidEnvelope},
		"cancelled":            {cancelled, v, seed, signed(seed), context.Canceled},
		"nil verifier":         {context.Background(), nil, seed, signed(seed), ErrSchemeRefused},
		"zero verifier":        {context.Background(), &Verifier{}, seed, signed(seed), ErrSchemeRefused},
	} {
		if err := tc.v.VerifyPAE(tc.ctx, "ECDSA-SHA384", tc.pae, tc.sigs); !errors.Is(err, tc.want) {
			t.Errorf("%s: VerifyPAE = %v, want %v", name, err, tc.want)
		}
	}
}

func TestVerify_RefusesInvalidEnvelopeAndDocument(t *testing.T) {
	v := newVerifier(t, ecKey(t, elliptic.P384()).Public(), "ECDSA-SHA384")
	if _, err := v.Verify(context.Background(), []byte("{}")); !errors.Is(err, ErrInvalidEnvelope) {
		t.Errorf("Verify = %v, want ErrInvalidEnvelope", err)
	}
	envelope, err := Marshal(&Envelope{PayloadType: PayloadType, Payload: []byte("[]"), Signatures: []Signature{{KeyID: testRef.String()}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Verify(context.Background(), envelope); !errors.Is(err, ErrInvalidDocument) {
		t.Errorf("Verify = %v, want ErrInvalidDocument", err)
	}
}

func TestNewVerifier_RefusesPrivateKeyPin(t *testing.T) {
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []crypto.PublicKey{ecKey(t, elliptic.P384()), edKey} {
		if _, err := NewVerifier([]Pin{{Ref: testRef, Key: key}}, allSchemes()); !errors.Is(err, ErrPrivateKeyPin) {
			t.Errorf("%T: NewVerifier = %v, want ErrPrivateKeyPin", key, err)
		}
	}
}

func TestNewVerifier_RefusesEmptyPinsOrSet(t *testing.T) {
	pin := Pin{Ref: testRef, Key: ecKey(t, elliptic.P384()).Public()}
	if _, err := NewVerifier(nil, allSchemes()); !errors.Is(err, ErrInvalidPin) {
		t.Errorf("no pins: %v, want ErrInvalidPin", err)
	}
	if _, err := NewVerifier([]Pin{pin}, nil); !errors.Is(err, cryptoagility.ErrNoAllowedAlgorithm) {
		t.Errorf("no schemes: %v, want ErrNoAllowedAlgorithm", err)
	}
}

func TestNewVerifier_RefusesInvalidPin(t *testing.T) {
	key := ecKey(t, elliptic.P384()).Public()
	for name, pins := range map[string][]Pin{
		"no key ID":          {{Key: key}},
		"no key":             {{Ref: testRef}},
		"same key ref twice": {{Ref: testRef, Key: key}, {Ref: testRef, Key: key}},
		"short Ed25519 key":  {{Ref: testRef, Key: ed25519.PublicKey{1}}},
	} {
		if _, err := NewVerifier(pins, allSchemes()); !errors.Is(err, ErrInvalidPin) {
			t.Errorf("%s: NewVerifier = %v, want ErrInvalidPin", name, err)
		}
	}
}

func TestVerifier_SchemesSortedAndFixed(t *testing.T) {
	allowed := cryptoagility.NewSet("Ed25519", "ECDSA-SHA384")
	v, err := NewVerifier([]Pin{{Ref: testRef, Key: ecKey(t, elliptic.P384()).Public()}}, allowed)
	if err != nil {
		t.Fatal(err)
	}
	allowed["ECDSA-SHA256"] = struct{}{}
	if got := v.Schemes(); !slices.Equal(got, []string{"ECDSA-SHA384", "Ed25519"}) {
		t.Errorf("Schemes = %v", got)
	}
}
