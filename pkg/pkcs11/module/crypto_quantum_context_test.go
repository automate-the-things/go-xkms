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

package module

import (
	"bytes"
	"encoding/binary"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// circlVerifyMLDSA65Context verifies a signature made under a context string
// with cloudflare/circl, an ML-DSA implementation the module does not use.
func circlVerifyMLDSA65Context(t *testing.T, publicKey, message, context, signature []byte) bool {
	t.Helper()
	var pk mldsa65.PublicKey
	require.NoError(t, pk.UnmarshalBinary(publicKey))
	return mldsa65.Verify(&pk, message, context, signature)
}

// mldsaContextMechanism is CKM_ML_DSA with the parameter the C ABI decodes out
// of CK_SIGN_ADDITIONAL_CONTEXT.
func mldsaContextMechanism(context []byte) *Mechanism {
	return &Mechanism{Type: CKM_ML_DSA, TypedParameter: context}
}

// hedgedMechanism is mldsaContextMechanism with the raw structure the C ABI keeps
// beside the decoded context, asking for CKH_HEDGE_REQUIRED.
func hedgedMechanism(context []byte) *Mechanism {
	mech := mldsaContextMechanism(context)
	mech.Parameter = make([]byte, 3*ckULongSize)
	binary.NativeEndian.PutUint64(mech.Parameter, mldsaHedgeRequired)
	return mech
}

// givenContext is the per-message parameter of a well-formed structure.
func givenContext(context string) func() ([]byte, bool) {
	return func() ([]byte, bool) { return []byte(context), true }
}

// startNextMessage ends one message of a message-based operation and leaves the
// operation ready for the next.
func startNextMessage(t *testing.T, m *Module, session SessionHandle, opType OperationType) {
	t.Helper()
	opState, rv := m.messageOperationBinding(session, opType)
	require.Equal(t, CKR_OK, rv)
	require.Equal(t, CKR_OK, m.restoreMessageOperation(session, opState))
}

// refusedMLDSAParameters are the mechanism parameters neither init call takes.
func refusedMLDSAParameters() map[string]*Mechanism {
	return map[string]*Mechanism{
		"context over 255 bytes":  mldsaContextMechanism(bytes.Repeat([]byte{1}, 256)),
		"parameter not decoded":   {Type: CKM_ML_DSA, Parameter: []byte{1}},
		"parameter of other type": {Type: CKM_ML_DSA, TypedParameter: "tls"},
	}
}

func TestQuantumSign_AdditionalContext(t *testing.T) {
	message := []byte("signed under a context")
	context := []byte("tls13")

	m, client := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-context",
		parameterSetAttribute(CKP_ML_DSA_65))
	publicKey := objectAttribute(t, m, pub, CKA_VALUE)

	assertContext := func(t *testing.T, signature, want []byte) {
		t.Helper()
		assert.True(t, circlVerifyMLDSA65Context(t, publicKey, message, want, signature))
		assert.False(t, circlVerifyMLDSA65Context(t, publicKey, message, []byte("other"), signature))
	}

	t.Run("single part", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.SignInit(session, mldsaContextMechanism(context), priv))
		signature, rv := m.Sign(session, message)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, context)
		assert.False(t, circlVerifyMLDSA65Context(t, publicKey, message, nil, signature))
		require.Equal(t, CKR_OK, m.FinishOperation(session, OperationSign))
	})

	t.Run("multi part", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.SignInit(session, mldsaContextMechanism(context), priv))
		require.Equal(t, CKR_OK, m.SignUpdate(session, message[:5]))
		require.Equal(t, CKR_OK, m.SignUpdate(session, message[5:]))
		signature, rv := m.SignFinal(session)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, context)
		require.Equal(t, CKR_OK, m.FinishOperation(session, OperationSign))
	})

	t.Run("a context named by one message ends with it", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))

		signature, rv := m.SignMessage(session, message, givenContext("one message"))
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, []byte("one message"))
		startNextMessage(t, m, session, OperationSign)

		signature, rv = m.SignMessage(session, message)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, context)
		startNextMessage(t, m, session, OperationSign)

		malformed := func() ([]byte, bool) { return nil, false }
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.SignMessageBegin(session, malformed))
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID,
			m.SignMessageBegin(session, givenContext(string(make([]byte, 256)))))
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("a kept signature is not given out under another context", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, &Mechanism{Type: CKM_ML_DSA}, priv))
		sign := func(name string) []byte {
			signature, rv := m.SignMessage(session, message, givenContext(name))
			require.Equal(t, CKR_OK, rv)
			assertContext(t, signature, []byte(name))
			return signature
		}
		// A length query keeps the signature for the call that collects it.
		kept := sign("first")
		assert.Equal(t, kept, sign("first"))
		sign("second")
		startNextMessage(t, m, session, OperationSign)
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("a kept signature is not given out for another message", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		other := []byte("a message changed after the length query")
		kept, rv := m.SignMessage(session, message)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, kept, context)

		signature, rv := m.SignMessage(session, other)
		require.Equal(t, CKR_OK, rv)
		assert.True(t, circlVerifyMLDSA65Context(t, publicKey, other, context, signature), "one-part call")

		// A message in parts is another message too, with a Begin call or not.
		for name, begin := range map[string]bool{"after Begin": true, "without Begin": false} {
			want := context
			_, rv = m.SignMessage(session, message)
			require.Equal(t, CKR_OK, rv, name)
			if begin {
				want = []byte("parts")
				require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("parts")), name)
			}
			signature, rv = m.SignMessageNext(session, other, true)
			require.Equal(t, CKR_OK, rv, name)
			assert.True(t, circlVerifyMLDSA65Context(t, publicKey, other, want, signature), name)
			startNextMessage(t, m, session, OperationSign)
		}
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("a message is active from its Begin call", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("message")))

		assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, nil))
		assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, givenContext("message")))
		assert.Equal(t, CKR_ARGUMENTS_BAD, m.SignMessageBegin(session, givenContext("other")))
		_, rv := m.SignMessage(session, []byte("nested"))
		assert.Equal(t, CKR_OPERATION_ACTIVE, rv)
		_, rv = m.SignMessage(session, []byte("nested"), givenContext("other"))
		assert.Equal(t, CKR_ARGUMENTS_BAD, rv)

		// The active message goes on under its own context.
		signature, rv := m.SignMessageNext(session, message, true)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, []byte("message"))
		startNextMessage(t, m, session, OperationSign)

		require.Equal(t, CKR_OK, m.SignMessageBegin(session, nil), "the next message starts")
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("a multi-part message gives one signature until it is collected", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		_, rv := m.SignMessageNext(session, message[:5], false, givenContext("message"))
		require.Equal(t, CKR_OK, rv)
		kept, rv := m.SignMessageNext(session, message[5:], true)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, kept, []byte("message"))

		_, rv = m.SignMessageNext(session, message[5:], true, givenContext("other"))
		assert.Equal(t, CKR_ARGUMENTS_BAD, rv)
		for _, part := range [][]byte{message[5:], nil} {
			again, rv := m.SignMessageNext(session, part, true, givenContext("message"))
			require.Equal(t, CKR_OK, rv)
			assert.Equal(t, kept, again)
		}
		startNextMessage(t, m, session, OperationSign)

		signature, rv := m.SignMessage(session, message)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, context)
		startNextMessage(t, m, session, OperationSign)
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	for name, mech := range refusedMLDSAParameters() {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.SignInit(session, mech, priv))
			assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, m.FinishOperation(session, OperationSign))
		})
	}

	t.Run("key held by a backend", func(t *testing.T) {
		remote := &Object{Class: CKO_PRIVATE_KEY, KeyType: CKK_ML_DSA, KeyID: "remote"}
		sess := mustSession(t, m, session)

		handled, rv := m.quantumSignInit(sess, mldsaContextMechanism(context), priv, remote)
		assert.True(t, handled, "a context the transport would drop must be refused here")
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, rv)

		handled, _ = m.quantumSignInit(sess, mldsaContextMechanism(nil), priv, remote)
		assert.False(t, handled)

		// The transport cannot ask the backend for a hedged signature.
		for name, named := range map[string][]byte{"empty context": nil, "context": context} {
			handled, rv = m.quantumSignInit(sess, hedgedMechanism(named), priv, remote)
			assert.True(t, handled, name)
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, rv, name)
		}
		preferred := hedgedMechanism(nil)
		preferred.Parameter[0] = 0
		handled, _ = m.quantumSignInit(sess, preferred, priv, remote)
		assert.False(t, handled, "a preference is no requirement")
		handled, _ = m.quantumVerifyInit(sess, hedgedMechanism(nil), pub, remote)
		assert.False(t, handled, "a verification ignores the variant")
	})

	t.Run("hedged signature with the key held here", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.SignInit(session, hedgedMechanism(context), priv))
		signature, rv := m.Sign(session, message)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, context)
		require.Equal(t, CKR_OK, m.FinishOperation(session, OperationSign))
	})

	t.Run("the caller's context buffer is copied", func(t *testing.T) {
		qcm, ok := m.quantumCryptoManager()
		require.True(t, ok)
		vendor := &Mechanism{Type: CKM_VENDOR_ML_DSA_65}
		buffer := bytes.Clone(context)

		signOp, err := qcm.QuantumSignInit(vendor, priv, "", "", objectAttribute(t, m, priv, CKA_VALUE), buffer)
		require.NoError(t, err)
		verifyOp, err := qcm.QuantumVerifyInit(vendor, pub, "", "", publicKey, buffer)
		require.NoError(t, err)
		copy(buffer, "XXXXX")

		signature, err := qcm.QuantumSign(signOp, message)
		require.NoError(t, err)
		assertContext(t, signature, context)
		require.NoError(t, qcm.QuantumVerify(verifyOp, message, signature))
	})

	t.Run("other mechanism refuses the parameter unread", func(t *testing.T) {
		rsaState := &OperationState{Type: OperationSign, Mechanism: CKM_RSA_PKCS, CryptoOp: &SignOperation{}}
		sess := mustSession(t, m, session)
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, beginMessage(sess, rsaState, func() ([]byte, bool) {
			t.Error("the parameter was read")
			return nil, true
		}))
		assert.Equal(t, CKR_OK, beginMessage(sess, rsaState, nil))
		assert.Equal(t, CKR_OPERATION_ACTIVE, beginMessage(sess, rsaState, nil), "its message is active too")
		assert.Equal(t, CKR_OPERATION_ACTIVE, startOnePartMessage(sess, rsaState, message, nil))
		sess.ClearOperationType(OperationSign)
	})

	assert.False(t, client.signCalled, "no ML-DSA signature may come from the transport")
}

func TestQuantumVerify_AdditionalContext(t *testing.T) {
	message := []byte("verified under a context")
	context := []byte("tls13")

	m, client := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-context",
		parameterSetAttribute(CKP_ML_DSA_65))

	// The signature comes from circl, so the module's signer cannot hide a
	// context both halves ignore.
	var seed [mldsa65.SeedSize]byte
	copy(seed[:], objectAttribute(t, m, priv, CKA_VALUE))
	_, circlKey := mldsa65.NewKeyFromSeed(&seed)
	signature := make([]byte, mldsa65.SignatureSize)
	require.NoError(t, mldsa65.SignTo(circlKey, message, context, false, signature))

	verdicts := map[string]struct {
		context []byte
		want    CK_RV
	}{
		"same context":  {context: context, want: CKR_OK},
		"other context": {context: []byte("ssh"), want: CKR_SIGNATURE_INVALID},
		"no context":    {context: nil, want: CKR_SIGNATURE_INVALID},
	}
	for name, tt := range verdicts {
		t.Run(name, func(t *testing.T) {
			mech := mldsaContextMechanism(tt.context)

			require.Equal(t, CKR_OK, m.VerifyInit(session, mech, pub))
			assert.Equal(t, tt.want, m.Verify(session, message, signature), "C_Verify")

			require.Equal(t, CKR_OK, m.VerifyInit(session, mech, pub))
			require.Equal(t, CKR_OK, m.VerifyUpdate(session, message))
			assert.Equal(t, tt.want, m.VerifyFinal(session, signature), "C_VerifyFinal")

			require.NoError(t, m.VerifySignatureInit(session, mech, pub, signature))
			assert.Equal(t, tt.want, FromError(m.VerifySignature(session, message)), "C_VerifySignature")
		})
	}

	t.Run("a context named by one message ends with it", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageVerifyInit(session, &Mechanism{Type: CKM_ML_DSA}, pub))
		assert.Equal(t, CKR_OK, m.VerifyMessage(session, message, signature, givenContext(string(context))))
		assert.Equal(t, CKR_SIGNATURE_INVALID, m.VerifyMessage(session, message, signature))
		require.Equal(t, CKR_OK, m.MessageVerifyFinal(session))
	})

	t.Run("a message is active from its Begin call", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageVerifyInit(session, &Mechanism{Type: CKM_ML_DSA}, pub))
		require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, givenContext(string(context))))

		assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessageBegin(session, nil))
		assert.Equal(t, CKR_ARGUMENTS_BAD, m.VerifyMessageBegin(session, givenContext("other")))
		assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessage(session, message, signature))
		assert.Equal(t, CKR_ARGUMENTS_BAD, m.VerifyMessage(session, message, signature, givenContext("other")))

		// The active message goes on under its own context.
		assert.Equal(t, CKR_OK, m.VerifyMessageNext(session, message, signature, true))
		require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, nil), "the next message starts")
		require.Equal(t, CKR_OK, m.MessageVerifyFinal(session))
	})

	for name, mech := range refusedMLDSAParameters() {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.VerifyInit(session, mech, pub))
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID,
				FromError(m.VerifySignatureInit(session, mech, pub, signature)))
		})
	}

	assert.False(t, client.verifyCalled, "no ML-DSA verdict may come from the transport")
}
