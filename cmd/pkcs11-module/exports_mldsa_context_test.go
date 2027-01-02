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

package main

import (
	"bytes"
	"encoding/binary"
	"math"
	"reflect"
	"runtime"
	"testing"
	"unsafe"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	"github.com/jeremyhahn/go-xkms/pkg/pkcs11/module"
)

// CK_HEDGE_TYPE values (PKCS#11 v3.2 section 6.67.5), written out because a
// test file cannot read them from the C header.
const (
	hedgePreferred        = 0
	hedgeRequired         = 1
	deterministicRequired = 2
)

// signContextLayout is where a caller of this platform puts the fields of
// CK_SIGN_ADDITIONAL_CONTEXT. It is stated here a second time, in Go, so that
// the layout of the C header is checked against something other than itself.
//
// CK_ULONG is an unsigned long: four bytes on Windows, where the structure is
// packed, and as wide as a pointer elsewhere.
func signContextLayout(goos string) (ulong, context, length, size int) {
	const pointer = int(unsafe.Sizeof(uintptr(0)))
	ulong = pointer
	if goos == "windows" {
		ulong = 4
	}
	return ulong, ulong, ulong + pointer, 2*ulong + pointer
}

var signContextULong, signContextPointerOffset, signContextLengthOffset, signContextSize = signContextLayout(runtime.GOOS)

// putSignContextULong writes a CK_ULONG field of the structure.
func putSignContextULong(buf []byte, offset int, v uint64) {
	var field [8]byte
	binary.LittleEndian.PutUint64(field[:], v)
	copy(buf[offset:offset+signContextULong], field[:])
}

// signContextBuf lays out a CK_SIGN_ADDITIONAL_CONTEXT.
func signContextBuf(t testing.TB, hedge uint64, context []byte) []byte {
	buf := newAlignedBuf(signContextSize)
	putSignContextULong(buf, 0, hedge)
	if len(context) != 0 {
		putPtr(t, buf, signContextPointerOffset, bytePtr(context))
	}
	putSignContextULong(buf, signContextLengthOffset, uint64(len(context)))
	return buf
}

// mldsaMechanism is CKM_ML_DSA with a CK_SIGN_ADDITIONAL_CONTEXT.
func mldsaMechanism(t testing.TB, hedge uint64, context string) []byte {
	return buildCMechanismWithParam(t, module.CKM_ML_DSA, signContextBuf(t, hedge, []byte(context)))
}

// generateMLDSAKeyPairViaC drives C_GenerateKeyPair for an ML-DSA-65 pair and
// returns the handles with a checker of the pair's signatures. The checker is
// cloudflare/circl, which the module does not use, so a context that both the
// module's signer and its verifier drop cannot pass.
func generateMLDSAKeyPairViaC(t *testing.T, m *module.Module, session module.SessionHandle) (pub, priv module.ObjectHandle, valid func(message []byte, context string, signature []byte) bool) {
	t.Helper()

	entries := func(class module.ObjectClass, usage module.AttributeType) []byte {
		return buildCAttributeArray(t, []module.Attribute{
			module.NewUint32Attribute(module.CKA_CLASS, uint32(class)),
			module.NewUint32Attribute(module.CKA_KEY_TYPE, uint32(module.CKK_ML_DSA)),
			module.NewUint32Attribute(module.CKA_PARAMETER_SET, uint32(module.CKP_ML_DSA_65)),
			module.NewStringAttribute(module.CKA_LABEL, "mldsa-context"),
			module.NewBoolAttribute(module.CKA_TOKEN, false),
			module.NewBoolAttribute(usage, true),
		})
	}
	pubTemplate := entries(module.CKO_PUBLIC_KEY, module.CKA_VERIFY)
	privTemplate := entries(module.CKO_PRIVATE_KEY, module.CKA_SIGN)

	fn := reflect.ValueOf(C_GenerateKeyPair)
	ft := fn.Type()
	args := []reflect.Value{
		scalarOf(ft, 0, uint64(session)),
		cMechanismPtr(buildCMechanism(module.CKM_ML_DSA_KEY_PAIR_GEN), ft, 1),
		cAttributePtr(pubTemplate, ft, 2),
		scalarOf(ft, 3, attrCount(pubTemplate)),
		cAttributePtr(privTemplate, ft, 4),
		scalarOf(ft, 5, attrCount(privTemplate)),
		allocOf(ft, 6),
		allocOf(ft, 7),
	}
	if rv := module.CK_RV(fn.Call(args)[0].Uint()); rv != module.CKR_OK {
		t.Fatalf("C_GenerateKeyPair(ML-DSA-65) = %s, want CKR_OK", rv)
	}
	pub, priv = handleOf(args[6]), handleOf(args[7])

	attrs, rv := m.GetAttributeValue(session, pub, []module.Attribute{{Type: module.CKA_VALUE}})
	if rv != module.CKR_OK {
		t.Fatalf("GetAttributeValue(CKA_VALUE) = %s, want CKR_OK", rv)
	}
	var key mldsa65.PublicKey
	if err := key.UnmarshalBinary(attrs[0].Value); err != nil {
		t.Fatalf("CKA_VALUE is not an ML-DSA-65 public key: %v", err)
	}
	return pub, priv, func(message []byte, context string, signature []byte) bool {
		return mldsa65.Verify(&key, message, []byte(context), signature)
	}
}

// messageCallViaC drives C_SignMessage, C_SignMessageNext, C_VerifyMessage or
// C_VerifyMessageNext, which share their first six arguments. lastArg is the
// seventh: a length pointer when signing, a length when verifying.
func messageCallViaC(fn any, session module.SessionHandle, param, data, signature []byte, lastArg func(reflect.Type) reflect.Value) module.CK_RV {
	fv := reflect.ValueOf(fn)
	ft := fv.Type()
	out := fv.Call([]reflect.Value{
		scalarOf(ft, 0, uint64(session)),
		messageParamPtr(param, ft),
		scalarOf(ft, 2, uint64(len(param))),
		setBufferPtr(data, ft, 3),
		scalarOf(ft, 4, uint64(len(data))),
		setBufferPtr(signature, ft, 5),
		lastArg(ft),
	})
	runtime.KeepAlive(param)
	runtime.KeepAlive(data)
	runtime.KeepAlive(signature)
	return module.CK_RV(out[0].Uint())
}

// messageParamPtr is a message function's pParameter: NULL for a nil buffer.
func messageParamPtr(param []byte, ft reflect.Type) reflect.Value {
	if param == nil {
		return reflect.Zero(ft.In(1))
	}
	return cPtr(unsafe.Pointer(&param[0]), ft, 1)
}

// signMessageParamViaC signs one message with a per-message parameter into a
// buffer of the given size; size 0 is the length query.
func signMessageParamViaC(fn any, session module.SessionHandle, param, data []byte, size int) ([]byte, module.CK_RV) {
	signature := make([]byte, size)
	var length reflect.Value
	rv := messageCallViaC(fn, session, param, data, signature, func(ft reflect.Type) reflect.Value {
		length = reflect.New(ft.In(6).Elem())
		length.Elem().SetUint(uint64(size))
		return length
	})
	if rv != module.CKR_OK || size == 0 {
		return nil, rv
	}
	return signature[:length.Elem().Uint()], rv
}

// verifyMessageParamViaC verifies one message with a per-message parameter.
func verifyMessageParamViaC(fn any, session module.SessionHandle, param, data, signature []byte) module.CK_RV {
	return messageCallViaC(fn, session, param, data, signature, func(ft reflect.Type) reflect.Value {
		return scalarOf(ft, 6, uint64(len(signature)))
	})
}

// messageBeginViaC drives C_SignMessageBegin or C_VerifyMessageBegin.
func messageBeginViaC(fn any, session module.SessionHandle, param []byte) module.CK_RV {
	fv := reflect.ValueOf(fn)
	ft := fv.Type()
	out := fv.Call([]reflect.Value{
		scalarOf(ft, 0, uint64(session)),
		messageParamPtr(param, ft),
		scalarOf(ft, 2, uint64(len(param))),
	})
	runtime.KeepAlive(param)
	return module.CK_RV(out[0].Uint())
}

// TestSignContextLayout checks the size and the offsets of
// CK_SIGN_ADDITIONAL_CONTEXT that the module reads against those of each
// platform. The compiler checks the same sums in the C header, so a build for
// another platform fails where this test does not run.
func TestSignContextLayout(t *testing.T) {
	type layout struct{ ulong, context, length, size int }
	pointer := int(unsafe.Sizeof(uintptr(0)))
	platforms := map[string]layout{
		"windows": {ulong: 4, context: 4, length: 4 + pointer, size: 8 + pointer},
		"linux":   {ulong: pointer, context: pointer, length: 2 * pointer, size: 3 * pointer},
		"darwin":  {ulong: pointer, context: pointer, length: 2 * pointer, size: 3 * pointer},
	}
	for goos, want := range platforms {
		var got layout
		got.ulong, got.context, got.length, got.size = signContextLayout(goos)
		if got != want {
			t.Errorf("%s: layout = %+v, want %+v", goos, got, want)
		}
	}

	if got := mechanismParameterDecoders[module.CKM_ML_DSA].StructSize; int(got) != signContextSize {
		t.Fatalf("sizeof(CK_SIGN_ADDITIONAL_CONTEXT) = %d, want %d on %s", got, signContextSize, runtime.GOOS)
	}
	context := []byte("tls")
	buf := signContextBuf(t, deterministicRequired, context)
	hedge, pointerField, length := signContextFields(unsafe.Pointer(&buf[0]))
	runtime.KeepAlive(buf)
	if hedge != deterministicRequired || pointerField != bytePtr(context) || int(length) != len(context) {
		t.Fatalf("fields = %d, %p, %d, want %d, %p, %d",
			hedge, pointerField, length, deterministicRequired, bytePtr(context), len(context))
	}
}

// TestMechanismLayout checks that C_SignInit takes a CK_MECHANISM of the size a
// caller of this platform builds, and that the module reads each field where
// that caller put it.
func TestMechanismLayout(t *testing.T) {
	mechanism := reflect.TypeOf(C_SignInit).In(1).Elem()
	if got := int(mechanism.Size()); got != signContextSize {
		t.Fatalf("sizeof(CK_MECHANISM) = %d, want %d on %s", got, signContextSize, runtime.GOOS)
	}

	parameter := signContextBuf(t, hedgePreferred, []byte("tls"))
	buf := buildCMechanismWithParam(t, module.CKM_ML_DSA, parameter)
	fields := reflect.ValueOf(mechanismFields)
	out := fields.Call([]reflect.Value{cMechanismPtr(buf, fields.Type(), 0)})
	runtime.KeepAlive(buf)
	mechType, pointerField, length := out[0].Uint(), out[1].UnsafePointer(), out[2].Uint()
	if mechType != uint64(module.CKM_ML_DSA) || pointerField != bytePtr(parameter) || length != uint64(len(parameter)) {
		t.Fatalf("fields = %#x, %p, %d, want %#x, %p, %d",
			mechType, pointerField, length, uint64(module.CKM_ML_DSA), bytePtr(parameter), len(parameter))
	}
}

func TestDecodeSignAdditionalContext(t *testing.T) {
	longest := bytes.Repeat([]byte{7}, 255)
	nullContext := newAlignedBuf(signContextSize)
	putSignContextULong(nullContext, signContextLengthOffset, 4)
	unaddressable := signContextBuf(t, hedgePreferred, []byte("ctx"))
	putSignContextULong(unaddressable, signContextLengthOffset, math.MaxUint64)

	cases := map[string]struct {
		buf       []byte
		want      []byte
		wantHedge int
		wantOK    bool
	}{
		"hedge preferred":          {buf: signContextBuf(t, hedgePreferred, []byte("tls")), want: []byte("tls"), wantOK: true},
		"hedge required":           {buf: signContextBuf(t, hedgeRequired, []byte("tls")), want: []byte("tls"), wantHedge: hedgeRequired, wantOK: true},
		"deterministic required":   {buf: signContextBuf(t, deterministicRequired, []byte("tls")), want: []byte("tls"), wantHedge: deterministicRequired, wantOK: true},
		"empty context":            {buf: signContextBuf(t, hedgePreferred, nil), wantOK: true},
		"longest context":          {buf: signContextBuf(t, hedgePreferred, longest), want: longest, wantOK: true},
		"context over 255 bytes":   {buf: signContextBuf(t, hedgePreferred, append(longest, 7))},
		"unknown hedge variant":    {buf: signContextBuf(t, 3, []byte("tls"))},
		"length without a pointer": {buf: nullContext},
		"length not addressable":   {buf: unaddressable},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			got, ok := decodeSignAdditionalContext(unsafe.Pointer(&tt.buf[0]))
			runtime.KeepAlive(tt.buf)
			if ok != tt.wantOK {
				t.Fatalf("decoded = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			param, isParam := got.(*signAdditionalContext)
			if !isParam || !bytes.Equal(param.SignContext(), tt.want) {
				t.Fatalf("context = %v, want %v", got, tt.want)
			}
			if param.HedgeRequired() != (tt.wantHedge == hedgeRequired) ||
				param.DeterministicRequired() != (tt.wantHedge == deterministicRequired) {
				t.Fatalf("hedge required = %v, deterministic required = %v, want variant %d",
					param.HedgeRequired(), param.DeterministicRequired(), tt.wantHedge)
			}
		})
	}
}

// TestMLDSAInit_AdditionalContext proves the parameter of C_SignInit and
// C_VerifyInit reaches the signature and the verdict.
func TestMLDSAInit_AdditionalContext(t *testing.T) {
	m, session := newCryptoFixture(t)
	pub, priv, valid := generateMLDSAKeyPairViaC(t, m, session)
	data := []byte("signed under a context")

	if rv := messageInitViaC(t, C_SignInit, session, mldsaMechanism(t, hedgeRequired, "tls"), priv); rv != module.CKR_OK {
		t.Fatalf("C_SignInit = %s, want CKR_OK", rv)
	}
	signature := signViaC(t, session, data)
	if !valid(data, "tls", signature) {
		t.Fatal("the signature does not verify under the context C_SignInit named")
	}
	if valid(data, "", signature) {
		t.Fatal("the signature verifies under the empty context: the context was dropped")
	}

	for context, want := range map[string]module.CK_RV{"tls": module.CKR_OK, "ssh": module.CKR_SIGNATURE_INVALID} {
		// A verification ignores the hedge variant (v3.2 section 6.67.5).
		mech := mldsaMechanism(t, deterministicRequired, context)
		if rv := messageInitViaC(t, C_VerifyInit, session, mech, pub); rv != module.CKR_OK {
			t.Fatalf("C_VerifyInit(%q) = %s, want CKR_OK", context, rv)
		}
		if rv := verifyViaC(t, session, data, signature); rv != want {
			t.Fatalf("C_Verify(%q) = %s, want %s", context, rv, want)
		}
	}
}

// TestMLDSAInit_RefusedParameter proves a parameter the module cannot honour
// starts no operation.
func TestMLDSAInit_RefusedParameter(t *testing.T) {
	m, session := newCryptoFixture(t)
	pub, priv, _ := generateMLDSAKeyPairViaC(t, m, session)

	unknownHedge := mldsaMechanism(t, 3, "tls")
	short := buildCMechanismWithParam(t, module.CKM_ML_DSA, newAlignedBuf(signContextSize-8))
	deterministic := mldsaMechanism(t, deterministicRequired, "tls")

	cases := []struct {
		name string
		fn   any
		mech []byte
		key  module.ObjectHandle
	}{
		{"C_SignInit unknown hedge", C_SignInit, unknownHedge, priv},
		{"C_SignInit short structure", C_SignInit, short, priv},
		{"C_SignInit deterministic", C_SignInit, deterministic, priv},
		{"C_MessageSignInit deterministic", C_MessageSignInit, deterministic, priv},
		{"C_VerifyInit unknown hedge", C_VerifyInit, unknownHedge, pub},
		{"C_VerifyInit short structure", C_VerifyInit, short, pub},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			if rv := messageInitViaC(t, tt.fn, session, tt.mech, tt.key); rv != module.CKR_MECHANISM_PARAM_INVALID {
				t.Fatalf("got %s, want CKR_MECHANISM_PARAM_INVALID", rv)
			}
		})
	}

	// None of the refusals left an operation behind.
	if rv := messageInitViaC(t, C_SignInit, session, buildCMechanism(module.CKM_ML_DSA), priv); rv != module.CKR_OK {
		t.Fatalf("C_SignInit after the refusals = %s, want CKR_OK", rv)
	}
}

// TestMLDSASignMessage_AdditionalContext proves a message's own parameter
// governs that message alone, over the one the init call named.
func TestMLDSASignMessage_AdditionalContext(t *testing.T) {
	m, session := newCryptoFixture(t)
	_, priv, valid := generateMLDSAKeyPairViaC(t, m, session)
	data := []byte("signed under a context")
	param := signContextBuf(t, hedgePreferred, []byte("message"))
	other := signContextBuf(t, hedgePreferred, []byte("other"))

	if rv := messageInitViaC(t, C_MessageSignInit, session, mldsaMechanism(t, hedgePreferred, "operation"), priv); rv != module.CKR_OK {
		t.Fatalf("C_MessageSignInit = %s, want CKR_OK", rv)
	}
	assertSigned := func(call, context string, signature []byte, rv module.CK_RV) {
		t.Helper()
		if rv != module.CKR_OK {
			t.Fatalf("%s = %s, want CKR_OK", call, rv)
		}
		if !valid(data, context, signature) {
			t.Fatalf("%s: the signature does not verify under the context %q", call, context)
		}
	}

	signature, rv := signMessageParamViaC(C_SignMessage, session, param, data, mldsa65.SignatureSize)
	assertSigned("C_SignMessage with a parameter", "message", signature, rv)
	signature, rv = signMessageParamViaC(C_SignMessage, session, nil, data, mldsa65.SignatureSize)
	assertSigned("C_SignMessage without a parameter", "operation", signature, rv)

	// The length query signs and keeps the signature; a collecting call that
	// names another context must not be given it.
	if _, rv = signMessageParamViaC(C_SignMessage, session, param, data, 0); rv != module.CKR_OK {
		t.Fatalf("C_SignMessage length query = %s, want CKR_OK", rv)
	}
	signature, rv = signMessageParamViaC(C_SignMessage, session, other, data, mldsa65.SignatureSize)
	assertSigned("C_SignMessage after a query under another context", "other", signature, rv)

	// Nor may a collecting call that carries another message.
	if _, rv = signMessageParamViaC(C_SignMessage, session, param, []byte("queried message"), 0); rv != module.CKR_OK {
		t.Fatalf("C_SignMessage length query = %s, want CKR_OK", rv)
	}
	signature, rv = signMessageParamViaC(C_SignMessage, session, param, data, mldsa65.SignatureSize)
	assertSigned("C_SignMessage after a query for another message", "message", signature, rv)

	if rv = messageBeginViaC(C_SignMessageBegin, session, param); rv != module.CKR_OK {
		t.Fatalf("C_SignMessageBegin = %s, want CKR_OK", rv)
	}
	// The message is active before its first part (v3.2 section 5.14.3).
	if rv = messageBeginViaC(C_SignMessageBegin, session, nil); rv != module.CKR_OPERATION_ACTIVE {
		t.Fatalf("second C_SignMessageBegin = %s, want CKR_OPERATION_ACTIVE", rv)
	}
	if _, rv = signMessageParamViaC(C_SignMessage, session, nil, data, mldsa65.SignatureSize); rv != module.CKR_OPERATION_ACTIVE {
		t.Fatalf("C_SignMessage after C_SignMessageBegin = %s, want CKR_OPERATION_ACTIVE", rv)
	}
	signature, rv = signMessageParamViaC(C_SignMessageNext, session, nil, data, mldsa65.SignatureSize)
	assertSigned("C_SignMessageNext", "message", signature, rv)

	deterministic := signContextBuf(t, deterministicRequired, []byte("message"))
	if rv = messageBeginViaC(C_SignMessageBegin, session, deterministic); rv != module.CKR_MECHANISM_PARAM_INVALID {
		t.Fatalf("C_SignMessageBegin(deterministic) = %s, want CKR_MECHANISM_PARAM_INVALID", rv)
	}
}

// TestMLDSAVerifyMessage_AdditionalContext proves a message's own parameter
// governs the verdict on that message.
func TestMLDSAVerifyMessage_AdditionalContext(t *testing.T) {
	m, session := newCryptoFixture(t)
	pub, priv, _ := generateMLDSAKeyPairViaC(t, m, session)
	data := []byte("verified under a context")

	if rv := messageInitViaC(t, C_SignInit, session, mldsaMechanism(t, hedgePreferred, "message"), priv); rv != module.CKR_OK {
		t.Fatalf("C_SignInit = %s, want CKR_OK", rv)
	}
	signature := signViaC(t, session, data)

	if rv := messageInitViaC(t, C_MessageVerifyInit, session, buildCMechanism(module.CKM_ML_DSA), pub); rv != module.CKR_OK {
		t.Fatalf("C_MessageVerifyInit = %s, want CKR_OK", rv)
	}
	// A verification ignores the hedge variant (v3.2 section 6.67.5).
	param := signContextBuf(t, deterministicRequired, []byte("message"))
	if rv := verifyMessageParamViaC(C_VerifyMessage, session, param, data, signature); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessage with the context = %s, want CKR_OK", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessage, session, nil, data, signature); rv != module.CKR_SIGNATURE_INVALID {
		t.Fatalf("C_VerifyMessage without the context = %s, want CKR_SIGNATURE_INVALID", rv)
	}
	if rv := messageBeginViaC(C_VerifyMessageBegin, session, param); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageBegin = %s, want CKR_OK", rv)
	}
	// The message is active before its first part (v3.2 section 5.16.3).
	if rv := messageBeginViaC(C_VerifyMessageBegin, session, nil); rv != module.CKR_OPERATION_ACTIVE {
		t.Fatalf("second C_VerifyMessageBegin = %s, want CKR_OPERATION_ACTIVE", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessage, session, nil, data, signature); rv != module.CKR_OPERATION_ACTIVE {
		t.Fatalf("C_VerifyMessage after C_VerifyMessageBegin = %s, want CKR_OPERATION_ACTIVE", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessageNext, session, nil, data, signature); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageNext = %s, want CKR_OK", rv)
	}
}

// TestMLDSAMessage_NullParameterWithLength proves every message call refuses a
// NULL parameter that has a length, and that the refusal leaves the operation
// usable.
func TestMLDSAMessage_NullParameterWithLength(t *testing.T) {
	m, session := newCryptoFixture(t)
	pub, priv, valid := generateMLDSAKeyPairViaC(t, m, session)
	data := []byte("a message without a parameter")

	// call passes the given arguments after a NULL pParameter with a length.
	call := func(fn any, rest func(ft reflect.Type) []reflect.Value) module.CK_RV {
		fv := reflect.ValueOf(fn)
		ft := fv.Type()
		args := []reflect.Value{scalarOf(ft, 0, uint64(session)), reflect.Zero(ft.In(1)), scalarOf(ft, 2, uint64(signContextSize))}
		out := fv.Call(append(args, rest(ft)...))
		return module.CK_RV(out[0].Uint())
	}
	assertRefused := func(name string, rv module.CK_RV) {
		t.Helper()
		if rv != module.CKR_ARGUMENTS_BAD {
			t.Errorf("%s = %s, want CKR_ARGUMENTS_BAD", name, rv)
		}
	}
	noMore := func(reflect.Type) []reflect.Value { return nil }

	if rv := messageInitViaC(t, C_MessageSignInit, session, buildCMechanism(module.CKM_ML_DSA), priv); rv != module.CKR_OK {
		t.Fatalf("C_MessageSignInit = %s, want CKR_OK", rv)
	}
	lengthQuery := func(ft reflect.Type) []reflect.Value {
		return []reflect.Value{setBufferPtr(data, ft, 3), scalarOf(ft, 4, uint64(len(data))), reflect.Zero(ft.In(5)), allocOf(ft, 6)}
	}
	assertRefused("C_SignMessageBegin", call(C_SignMessageBegin, noMore))
	assertRefused("C_SignMessageNext", call(C_SignMessageNext, lengthQuery))
	assertRefused("C_SignMessage", call(C_SignMessage, lengthQuery))
	signature, rv := signMessageParamViaC(C_SignMessage, session, nil, data, mldsa65.SignatureSize)
	if rv != module.CKR_OK || !valid(data, "", signature) {
		t.Fatalf("C_SignMessage after the refusals = %s, want CKR_OK and a valid signature", rv)
	}

	if rv := messageInitViaC(t, C_MessageVerifyInit, session, buildCMechanism(module.CKM_ML_DSA), pub); rv != module.CKR_OK {
		t.Fatalf("C_MessageVerifyInit = %s, want CKR_OK", rv)
	}
	verify := func(ft reflect.Type) []reflect.Value {
		return []reflect.Value{setBufferPtr(data, ft, 3), scalarOf(ft, 4, uint64(len(data))), setBufferPtr(signature, ft, 5), scalarOf(ft, 6, uint64(len(signature)))}
	}
	assertRefused("C_VerifyMessageBegin", call(C_VerifyMessageBegin, noMore))
	assertRefused("C_VerifyMessageNext", call(C_VerifyMessageNext, verify))
	assertRefused("C_VerifyMessage", call(C_VerifyMessage, verify))
	if rv := verifyMessageParamViaC(C_VerifyMessage, session, nil, data, signature); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessage after the refusals = %s, want CKR_OK", rv)
	}
}

// signMessagePartViaC passes one part that is not the last to C_SignMessageNext.
func signMessagePartViaC(session module.SessionHandle, param, part []byte) module.CK_RV {
	return messageCallViaC(C_SignMessageNext, session, param, part, nil, func(ft reflect.Type) reflect.Value {
		return reflect.Zero(ft.In(6))
	})
}

// TestMLDSASignMessageNext_ContextIsFixedByFirstPart proves a message that has a
// part keeps its context: a call that names another context is refused and ends
// the message. Its parts and its kept signature are gone, and the message-based
// process signs the next message.
func TestMLDSASignMessageNext_ContextIsFixedByFirstPart(t *testing.T) {
	m, session := newCryptoFixture(t)
	_, priv, valid := generateMLDSAKeyPairViaC(t, m, session)
	first, last := []byte("first part, "), []byte("last part")
	message := append(bytes.Clone(first), last...)
	param := signContextBuf(t, hedgePreferred, []byte("message"))
	sameContext := signContextBuf(t, hedgeRequired, []byte("message"))
	other := signContextBuf(t, hedgePreferred, []byte("other"))

	// query is the first final call of the message, before the one that names
	// another context. A size of 0 is the length query.
	cases := map[string]struct {
		queryParam []byte
		querySize  int
		queryWant  module.CK_RV
		noQuery    bool
	}{
		"after a part":                             {noQuery: true},
		"after a length query":                     {queryParam: param, queryWant: module.CKR_OK},
		"after a length query without a parameter": {queryWant: module.CKR_OK},
		"after a buffer that is too small":         {queryParam: param, querySize: 1, queryWant: module.CKR_BUFFER_TOO_SMALL},
	}
	for name, tt := range cases {
		t.Run(name, func(t *testing.T) {
			if rv := messageInitViaC(t, C_MessageSignInit, session, mldsaMechanism(t, hedgePreferred, "operation"), priv); rv != module.CKR_OK {
				t.Fatalf("C_MessageSignInit = %s, want CKR_OK", rv)
			}
			defer messageFinalViaC(t, C_MessageSignFinal, session)
			if rv := messageBeginViaC(C_SignMessageBegin, session, param); rv != module.CKR_OK {
				t.Fatalf("C_SignMessageBegin = %s, want CKR_OK", rv)
			}
			if rv := signMessagePartViaC(session, nil, first); rv != module.CKR_OK {
				t.Fatalf("C_SignMessageNext(first part) = %s, want CKR_OK", rv)
			}
			if !tt.noQuery {
				if _, rv := signMessageParamViaC(C_SignMessageNext, session, tt.queryParam, last, tt.querySize); rv != tt.queryWant {
					t.Fatalf("C_SignMessageNext(last part, %d bytes) = %s, want %s", tt.querySize, rv, tt.queryWant)
				}
			}

			// A Begin inside the message is refused and leaves it as it is.
			if rv := messageBeginViaC(C_SignMessageBegin, session, other); rv != module.CKR_OPERATION_ACTIVE {
				t.Fatalf("C_SignMessageBegin under another context = %s, want CKR_OPERATION_ACTIVE", rv)
			}
			if rv := messageBeginViaC(C_SignMessageBegin, session, nil); rv != module.CKR_OPERATION_ACTIVE {
				t.Fatalf("C_SignMessageBegin inside a message = %s, want CKR_OPERATION_ACTIVE", rv)
			}

			if _, rv := signMessageParamViaC(C_SignMessageNext, session, other, last, mldsa65.SignatureSize); rv != module.CKR_ARGUMENTS_BAD {
				t.Fatalf("C_SignMessageNext under another context = %s, want CKR_ARGUMENTS_BAD", rv)
			}
			if rv := signMessagePartViaC(session, other, last); rv != module.CKR_OPERATION_NOT_INITIALIZED {
				t.Fatalf("C_SignMessageNext(part) after the refusal = %s, want CKR_OPERATION_NOT_INITIALIZED", rv)
			}
			if _, rv := signMessageParamViaC(C_SignMessageNext, session, sameContext, last, mldsa65.SignatureSize); rv != module.CKR_OPERATION_NOT_INITIALIZED {
				t.Fatalf("C_SignMessageNext(last part) after the refusal = %s, want CKR_OPERATION_NOT_INITIALIZED", rv)
			}

			// A fresh message with the same parts is signed under its own context.
			if rv := messageBeginViaC(C_SignMessageBegin, session, param); rv != module.CKR_OK {
				t.Fatalf("C_SignMessageBegin after the refusal = %s, want CKR_OK", rv)
			}
			if rv := signMessagePartViaC(session, nil, first); rv != module.CKR_OK {
				t.Fatalf("C_SignMessageNext(first part) of the fresh message = %s, want CKR_OK", rv)
			}
			signature, rv := signMessageParamViaC(C_SignMessageNext, session, sameContext, last, mldsa65.SignatureSize)
			if rv != module.CKR_OK {
				t.Fatalf("C_SignMessageNext(last part) = %s, want CKR_OK", rv)
			}
			if !valid(message, "message", signature) {
				t.Fatal("the signature does not cover every part under the context of the message")
			}

			// The collected message is over, so the next one takes its own context.
			if rv := messageBeginViaC(C_SignMessageBegin, session, other); rv != module.CKR_OK {
				t.Fatalf("C_SignMessageBegin of the next message = %s, want CKR_OK", rv)
			}
			signature, rv = signMessageParamViaC(C_SignMessageNext, session, nil, last, mldsa65.SignatureSize)
			if rv != module.CKR_OK || !valid(last, "other", signature) {
				t.Fatalf("the next message = %s, want CKR_OK and a signature over its own part and context", rv)
			}
			signature, rv = signMessageParamViaC(C_SignMessage, session, nil, first, mldsa65.SignatureSize)
			if rv != module.CKR_OK || !valid(first, "operation", signature) {
				t.Fatalf("C_SignMessage after the messages = %s, want CKR_OK and a valid signature", rv)
			}
		})
	}
}

// TestMLDSASignMessageNext_CollectsWithoutThePart proves the call that collects
// a kept signature may leave the last part out, and that a different or a
// further part is refused and ends the message, because the signature does not
// cover it.
func TestMLDSASignMessageNext_CollectsWithoutThePart(t *testing.T) {
	m, session := newCryptoFixture(t)
	_, priv, valid := generateMLDSAKeyPairViaC(t, m, session)
	first, last := []byte("first part, "), []byte("last part")

	if rv := messageInitViaC(t, C_MessageSignInit, session, buildCMechanism(module.CKM_ML_DSA), priv); rv != module.CKR_OK {
		t.Fatalf("C_MessageSignInit = %s, want CKR_OK", rv)
	}
	// queried is a message whose length query was made.
	queried := func(t *testing.T) {
		t.Helper()
		if rv := messageBeginViaC(C_SignMessageBegin, session, nil); rv != module.CKR_OK {
			t.Fatalf("C_SignMessageBegin = %s, want CKR_OK", rv)
		}
		if rv := signMessagePartViaC(session, nil, first); rv != module.CKR_OK {
			t.Fatalf("C_SignMessageNext(first part) = %s, want CKR_OK", rv)
		}
		if _, rv := signMessageParamViaC(C_SignMessageNext, session, nil, last, 0); rv != module.CKR_OK {
			t.Fatalf("C_SignMessageNext length query = %s, want CKR_OK", rv)
		}
	}
	assertEnded := func(t *testing.T) {
		t.Helper()
		if _, rv := signMessageParamViaC(C_SignMessageNext, session, nil, nil, mldsa65.SignatureSize); rv != module.CKR_OPERATION_NOT_INITIALIZED {
			t.Fatalf("C_SignMessageNext after the refusal = %s, want CKR_OPERATION_NOT_INITIALIZED", rv)
		}
	}

	queried(t)
	if _, rv := signMessageParamViaC(C_SignMessageNext, session, nil, []byte("other part"), mldsa65.SignatureSize); rv != module.CKR_ARGUMENTS_BAD {
		t.Fatalf("C_SignMessageNext(another part) = %s, want CKR_ARGUMENTS_BAD", rv)
	}
	assertEnded(t)
	queried(t)
	if rv := signMessagePartViaC(session, nil, last); rv != module.CKR_ARGUMENTS_BAD {
		t.Fatalf("C_SignMessageNext(one more part) = %s, want CKR_ARGUMENTS_BAD", rv)
	}
	assertEnded(t)

	queried(t)
	signature, rv := signMessageParamViaC(C_SignMessageNext, session, nil, nil, mldsa65.SignatureSize)
	if rv != module.CKR_OK || !valid(append(bytes.Clone(first), last...), "", signature) {
		t.Fatalf("C_SignMessageNext without the part = %s, want CKR_OK and a signature over both parts", rv)
	}
}

// TestMLDSAVerifyMessageNext_ContextIsFixedByFirstPart proves a message under
// verification keeps its context as well, and that naming another one ends it.
func TestMLDSAVerifyMessageNext_ContextIsFixedByFirstPart(t *testing.T) {
	m, session := newCryptoFixture(t)
	pub, priv, _ := generateMLDSAKeyPairViaC(t, m, session)
	first, last := []byte("first part, "), []byte("last part")
	param := signContextBuf(t, hedgePreferred, []byte("message"))
	other := signContextBuf(t, hedgePreferred, []byte("other"))

	if rv := messageInitViaC(t, C_SignInit, session, mldsaMechanism(t, hedgePreferred, "message"), priv); rv != module.CKR_OK {
		t.Fatalf("C_SignInit = %s, want CKR_OK", rv)
	}
	signature := signViaC(t, session, append(bytes.Clone(first), last...))

	if rv := messageInitViaC(t, C_MessageVerifyInit, session, buildCMechanism(module.CKM_ML_DSA), pub); rv != module.CKR_OK {
		t.Fatalf("C_MessageVerifyInit = %s, want CKR_OK", rv)
	}
	if rv := messageBeginViaC(C_VerifyMessageBegin, session, param); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageBegin = %s, want CKR_OK", rv)
	}
	// A NULL signature marks a part that is not the last.
	if rv := verifyMessageParamViaC(C_VerifyMessageNext, session, param, first, nil); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageNext(first part) = %s, want CKR_OK", rv)
	}
	if rv := messageBeginViaC(C_VerifyMessageBegin, session, other); rv != module.CKR_OPERATION_ACTIVE {
		t.Fatalf("C_VerifyMessageBegin under another context = %s, want CKR_OPERATION_ACTIVE", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessageNext, session, other, last, signature); rv != module.CKR_ARGUMENTS_BAD {
		t.Fatalf("C_VerifyMessageNext under another context = %s, want CKR_ARGUMENTS_BAD", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessageNext, session, nil, last, signature); rv != module.CKR_OPERATION_NOT_INITIALIZED {
		t.Fatalf("C_VerifyMessageNext(last part) after the refusal = %s, want CKR_OPERATION_NOT_INITIALIZED", rv)
	}

	// The process verifies a fresh message with the same parts.
	if rv := messageBeginViaC(C_VerifyMessageBegin, session, param); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageBegin after the refusal = %s, want CKR_OK", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessageNext, session, nil, first, nil); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageNext(first part) of the fresh message = %s, want CKR_OK", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessageNext, session, nil, last, signature); rv != module.CKR_OK {
		t.Fatalf("C_VerifyMessageNext(last part) = %s, want CKR_OK", rv)
	}
}

// TestMessageNext_RefusedArgumentsEndTheMessage proves a Next call whose
// arguments are refused before the module sees them ends the message too, for a
// mechanism with a context and for one without.
func TestMessageNext_RefusedArgumentsEndTheMessage(t *testing.T) {
	m, session := newCryptoFixture(t)
	mldsaPub, mldsaPriv, _ := generateMLDSAKeyPairViaC(t, m, session)
	rsaPub, rsaPriv := generateRSAKeyPairViaC(t, session)
	data := []byte("a part")

	// next calls a Next function with a part of the given address and length.
	next := func(fn any, param []byte, paramLen int, part, signature reflect.Value, partLen, lastArg uint64) module.CK_RV {
		fv := reflect.ValueOf(fn)
		ft := fv.Type()
		last := reflect.Zero(ft.In(6))
		if lastArg != 0 {
			last = scalarOf(ft, 6, lastArg)
		}
		if !part.IsValid() {
			part = reflect.Zero(ft.In(3))
		}
		if !signature.IsValid() {
			signature = reflect.Zero(ft.In(5))
		}
		out := fv.Call([]reflect.Value{scalarOf(ft, 0, uint64(session)), messageParamPtr(param, ft),
			scalarOf(ft, 2, uint64(paramLen)), part, scalarOf(ft, 4, partLen), signature, last})
		runtime.KeepAlive(param)
		return module.CK_RV(out[0].Uint())
	}
	var none reflect.Value
	short := newAlignedBuf(signContextSize - 8)
	refusals := map[string]struct {
		call       func(fn any) module.CK_RV
		want       module.CK_RV
		verifyOnly bool
	}{
		"short parameter": {want: module.CKR_MECHANISM_PARAM_INVALID, call: func(fn any) module.CK_RV {
			return next(fn, short, len(short), none, none, 0, 0)
		}},
		"NULL parameter with a length": {want: module.CKR_ARGUMENTS_BAD, call: func(fn any) module.CK_RV {
			return next(fn, nil, signContextSize, none, none, 0, 0)
		}},
		"NULL part with a length": {want: module.CKR_ARGUMENTS_BAD, call: func(fn any) module.CK_RV {
			return next(fn, nil, 0, none, none, 4, 0)
		}},
		"NULL signature with a length": {verifyOnly: true, want: module.CKR_ARGUMENTS_BAD, call: func(fn any) module.CK_RV {
			return next(fn, nil, 0, none, none, 0, 4)
		}},
	}

	flows := []struct {
		name              string
		init, begin, next any
		final             any
		mechanism         module.MechanismType
		key               module.ObjectHandle
		verify            bool
	}{
		{"ML-DSA sign", C_MessageSignInit, C_SignMessageBegin, C_SignMessageNext, C_MessageSignFinal, module.CKM_ML_DSA, mldsaPriv, false},
		{"RSA sign", C_MessageSignInit, C_SignMessageBegin, C_SignMessageNext, C_MessageSignFinal, module.CKM_SHA256_RSA_PKCS, rsaPriv, false},
		{"ML-DSA verify", C_MessageVerifyInit, C_VerifyMessageBegin, C_VerifyMessageNext, C_MessageVerifyFinal, module.CKM_ML_DSA, mldsaPub, true},
		{"RSA verify", C_MessageVerifyInit, C_VerifyMessageBegin, C_VerifyMessageNext, C_MessageVerifyFinal, module.CKM_SHA256_RSA_PKCS, rsaPub, true},
	}
	for _, flow := range flows {
		for name, refusal := range refusals {
			if refusal.verifyOnly && !flow.verify {
				continue
			}
			t.Run(flow.name+"/"+name, func(t *testing.T) {
				part := func() module.CK_RV {
					return next(flow.next, nil, 0, setBufferPtr(data, reflect.TypeOf(flow.next), 3), none, uint64(len(data)), 0)
				}
				if rv := messageInitViaC(t, flow.init, session, buildCMechanism(flow.mechanism), flow.key); rv != module.CKR_OK {
					t.Fatalf("init = %s, want CKR_OK", rv)
				}
				defer messageFinalViaC(t, flow.final, session)
				if rv := messageBeginViaC(flow.begin, session, nil); rv != module.CKR_OK {
					t.Fatalf("Begin = %s, want CKR_OK", rv)
				}
				if rv := part(); rv != module.CKR_OK {
					t.Fatalf("Next = %s, want CKR_OK", rv)
				}
				if rv := refusal.call(flow.next); rv != refusal.want {
					t.Fatalf("refused Next = %s, want %s", rv, refusal.want)
				}
				if rv := part(); rv != module.CKR_OPERATION_NOT_INITIALIZED {
					t.Fatalf("Next after the refusal = %s, want CKR_OPERATION_NOT_INITIALIZED", rv)
				}
				if rv := messageBeginViaC(flow.begin, session, nil); rv != module.CKR_OK {
					t.Fatalf("Begin after the refusal = %s, want CKR_OK", rv)
				}
			})
		}
	}
	runtime.KeepAlive(data)
}

// TestRSASignMessageNext_TwoCallForm proves the last C_SignMessageNext follows
// the length query and collect convention for a mechanism without a context.
func TestRSASignMessageNext_TwoCallForm(t *testing.T) {
	_, session := newCryptoFixture(t)
	pub, priv := generateRSAKeyPairViaC(t, session)
	mech := buildCMechanism(module.CKM_SHA256_RSA_PKCS)
	first, last := []byte("first part, "), []byte("last part")

	if rv := messageInitViaC(t, C_MessageSignInit, session, mech, priv); rv != module.CKR_OK {
		t.Fatalf("C_MessageSignInit = %s, want CKR_OK", rv)
	}
	if rv := messageBeginViaC(C_SignMessageBegin, session, nil); rv != module.CKR_OK {
		t.Fatalf("C_SignMessageBegin = %s, want CKR_OK", rv)
	}
	if rv := signMessagePartViaC(session, nil, first); rv != module.CKR_OK {
		t.Fatalf("C_SignMessageNext(first part) = %s, want CKR_OK", rv)
	}
	if _, rv := signMessageParamViaC(C_SignMessageNext, session, nil, last, 0); rv != module.CKR_OK {
		t.Fatalf("C_SignMessageNext length query = %s, want CKR_OK", rv)
	}
	if _, rv := signMessageParamViaC(C_SignMessageNext, session, nil, last, 1); rv != module.CKR_BUFFER_TOO_SMALL {
		t.Fatalf("C_SignMessageNext(1-byte buffer) = %s, want CKR_BUFFER_TOO_SMALL", rv)
	}
	signature, rv := signMessageParamViaC(C_SignMessageNext, session, nil, last, 256)
	if rv != module.CKR_OK {
		t.Fatalf("C_SignMessageNext = %s, want CKR_OK", rv)
	}

	if rv := messageInitViaC(t, C_VerifyInit, session, mech, pub); rv != module.CKR_OK {
		t.Fatalf("C_VerifyInit = %s, want CKR_OK", rv)
	}
	if rv := verifyViaC(t, session, append(bytes.Clone(first), last...), signature); rv != module.CKR_OK {
		t.Fatalf("C_Verify over both parts = %s, want CKR_OK", rv)
	}
}

// TestRSAMessage_RefusesMLDSAContext proves a well-formed
// CK_SIGN_ADDITIONAL_CONTEXT is refused for a mechanism that takes no
// per-message parameter, instead of being ignored.
func TestRSAMessage_RefusesMLDSAContext(t *testing.T) {
	_, session := newCryptoFixture(t)
	pub, priv := generateRSAKeyPairViaC(t, session)
	mech := buildCMechanism(module.CKM_SHA256_RSA_PKCS)
	param := signContextBuf(t, hedgePreferred, []byte("message"))
	data := []byte("rsa message")

	if rv := messageInitViaC(t, C_MessageSignInit, session, mech, priv); rv != module.CKR_OK {
		t.Fatalf("C_MessageSignInit = %s, want CKR_OK", rv)
	}
	if _, rv := signMessageParamViaC(C_SignMessage, session, param, data, 256); rv != module.CKR_MECHANISM_PARAM_INVALID {
		t.Fatalf("C_SignMessage = %s, want CKR_MECHANISM_PARAM_INVALID", rv)
	}
	if rv := messageInitViaC(t, C_MessageVerifyInit, session, mech, pub); rv != module.CKR_OK {
		t.Fatalf("C_MessageVerifyInit = %s, want CKR_OK", rv)
	}
	if rv := verifyMessageParamViaC(C_VerifyMessage, session, param, data, make([]byte, 256)); rv != module.CKR_MECHANISM_PARAM_INVALID {
		t.Fatalf("C_VerifyMessage = %s, want CKR_MECHANISM_PARAM_INVALID", rv)
	}
}
