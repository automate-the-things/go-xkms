// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

//go:build integration && pkcs11_cabi

package cabi

import (
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// TestSignMessageRejectsUnsupportedParameter proves the message-based signing
// entry points do not silently ignore a per-message parameter.
//
// CKM_ML_DSA alone takes one, a CK_SIGN_ADDITIONAL_CONTEXT
// (TestMLDSASignAdditionalContext); RSA, ECDSA and EdDSA message signing are
// parameterless. A module that accepted a parameter for one of those and dropped
// it would return a signature made under a different context than the caller
// asked for, so the call must be refused with CKR_MECHANISM_PARAM_INVALID,
// whether the parameter is of an unknown shape or a well-formed ML-DSA context.
// The parameterless (NULL) form must still work.
func TestSignMessageRejectsUnsupportedParameter(t *testing.T) {
	f := NewFixture(t)
	if !f.Module.HasV3() {
		t.Fatalf("the module at %s returned a v2.40 function list, which has no message-based functions", f.Module.Path())
	}

	_, priv := generateRSAKeyPair(t, f, 2048)
	data := []byte("message-based signing rejects an unsupported parameter")

	// CKM_RSA_PKCS takes no per-message parameter, so a non-NULL one is refused.
	if err := f.Session.MessageSignInit(CKM_RSA_PKCS, nil, priv); err != nil {
		t.Fatalf("C_MessageSignInit: %v", err)
	}
	err := f.Session.SignMessageProbe([]byte("unexpected-context"), data)
	if err == nil {
		t.Fatal("C_SignMessage accepted a per-message parameter this module cannot honour")
	}
	if got := RV(err); got != CKR_MECHANISM_PARAM_INVALID {
		t.Fatalf("C_SignMessage with a non-NULL parameter returned %s (0x%08X), want CKR_MECHANISM_PARAM_INVALID",
			rvName(got), got)
	}
	if _, err := f.Session.SignMessage(SignContextParams{Context: []byte("ctx")}, data); RV(err) != CKR_MECHANISM_PARAM_INVALID {
		t.Fatalf("C_SignMessage with an ML-DSA context on an RSA key returned %v, want CKR_MECHANISM_PARAM_INVALID", err)
	}

	// A failed C_SignMessage ends only that message's signing operation; the
	// message-based signing process stays active until C_MessageSignFinal
	// (PKCS#11 v3.2 §5.14.2). Re-initializing it is therefore refused, and the
	// parameterless form must succeed on the process that is still active.
	err = f.Session.MessageSignInit(CKM_RSA_PKCS, nil, priv)
	if got := RV(err); got != CKR_OPERATION_ACTIVE {
		t.Fatalf("C_MessageSignInit while the message-based signing process is active returned %s (0x%08X), want CKR_OPERATION_ACTIVE (v3.2 §5.14.1, §5.14.2)",
			rvName(got), got)
	}
	if err := f.Session.SignMessageProbe(nil, data); err != nil {
		t.Fatalf("C_SignMessage without a parameter on the still-active process: %v; a refused message must not end the message-based signing process (v3.2 §5.14.2)", err)
	}
}

// TestMLDSASignAdditionalContext proves the context of a
// CK_SIGN_ADDITIONAL_CONTEXT enters the ML-DSA signature, both as the mechanism
// parameter of an init function and as the parameter of one C_SignMessage. The
// signatures are checked with cloudflare/circl, which the module does not use,
// so a context that both halves of the module drop cannot pass.
func TestMLDSASignAdditionalContext(t *testing.T) {
	f := NewFixture(t)
	if !f.Module.HasV3() {
		t.Fatalf("the module at %s returned a v2.40 function list, which has no message-based functions", f.Module.Path())
	}

	flags, err := f.Module.mechanismFlags(f.Slot, CKM_ML_DSA)
	if err != nil {
		t.Fatalf("C_GetMechanismInfo(CKM_ML_DSA): %v", err)
	}
	if want := ckfMessageSign | ckfMessageVerify | ckfMultiMessage; flags&want != want {
		t.Fatalf("CKM_ML_DSA reports the flags 0x%08X, want all of 0x%08X: this test uses the message-based functions", flags, want)
	}

	pub, priv := generateMLDSA65KeyPair(t, f)
	publicKey, err := f.Session.Attribute(pub, CKA_VALUE)
	if err != nil {
		t.Fatalf("reading CKA_VALUE of the public key: %v", err)
	}
	var oracle mldsa65.PublicKey
	if err := oracle.UnmarshalBinary(publicKey); err != nil {
		t.Fatalf("CKA_VALUE is not an ML-DSA-65 public key: %v", err)
	}

	data := []byte("signed under a context")
	operation := SignContextParams{Hedge: CKH_HEDGE_PREFERRED, Context: []byte("operation")}
	message := SignContextParams{Hedge: CKH_HEDGE_PREFERRED, Context: []byte("message")}
	assertContext := func(call string, sig, context []byte) {
		t.Helper()
		if !mldsa65.Verify(&oracle, data, context, sig) {
			t.Fatalf("%s: the signature does not verify under the context %q", call, context)
		}
		if mldsa65.Verify(&oracle, data, nil, sig) {
			t.Fatalf("%s: the signature verifies under the empty context: the context %q was dropped", call, context)
		}
	}

	deterministic := SignContextParams{Hedge: CKH_DETERMINISTIC_REQUIRED, Context: operation.Context}
	if got := RV(f.Session.SignInit(CKM_ML_DSA, deterministic, priv)); got != CKR_MECHANISM_PARAM_INVALID {
		t.Fatalf("C_SignInit with CKH_DETERMINISTIC_REQUIRED returned %s (0x%08X), want CKR_MECHANISM_PARAM_INVALID: the module signs hedged",
			rvName(got), got)
	}

	if err := f.Session.SignInit(CKM_ML_DSA, operation, priv); err != nil {
		t.Fatalf("C_SignInit: %v", err)
	}
	sig, err := f.Session.Sign(data)
	if err != nil {
		t.Fatalf("C_Sign: %v", err)
	}
	assertContext("C_Sign", sig, operation.Context)

	if err := f.Session.VerifyInit(CKM_ML_DSA, operation, pub); err != nil {
		t.Fatalf("C_VerifyInit: %v", err)
	}
	if err := f.Session.Verify(data, sig); err != nil {
		t.Fatalf("C_Verify under the context of the signature: %v", err)
	}
	if err := f.Session.VerifyInit(CKM_ML_DSA, message, pub); err != nil {
		t.Fatalf("C_VerifyInit: %v", err)
	}
	if got := RV(f.Session.Verify(data, sig)); got != CKR_SIGNATURE_INVALID {
		t.Fatalf("C_Verify under another context returned %s (0x%08X), want CKR_SIGNATURE_INVALID", rvName(got), got)
	}

	if err := f.Session.MessageSignInit(CKM_ML_DSA, operation, priv); err != nil {
		t.Fatalf("C_MessageSignInit: %v", err)
	}
	sig, err = f.Session.SignMessage(message, data)
	if err != nil {
		t.Fatalf("C_SignMessage with a context: %v", err)
	}
	assertContext("C_SignMessage with a context", sig, message.Context)

	sig, err = f.Session.SignMessage(nil, data)
	if err != nil {
		t.Fatalf("C_SignMessage without a parameter: %v", err)
	}
	assertContext("C_SignMessage without a parameter", sig, operation.Context)
}
