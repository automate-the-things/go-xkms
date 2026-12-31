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
	"errors"
	"fmt"
	"sync"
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

// hedgeChoice is a decoded CK_SIGN_ADDITIONAL_CONTEXT with a hedge choice.
type hedgeChoice struct {
	context               []byte
	hedged, deterministic bool
}

func (c hedgeChoice) SignContext() []byte         { return c.context }
func (c hedgeChoice) HedgeRequired() bool         { return c.hedged }
func (c hedgeChoice) DeterministicRequired() bool { return c.deterministic }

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

// TestSign_RetryUnderAnotherMessage makes a length query with one message and the
// collecting call with another. The second call signs its own bytes; only a call
// that repeats the message collects the signature the query made.
func TestSign_RetryUnderAnotherMessage(t *testing.T) {
	first, second := []byte("message of the length query"), []byte("message of the call")

	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-retry",
		parameterSetAttribute(CKP_ML_DSA_65))
	publicKey := objectAttribute(t, m, pub, CKA_VALUE)

	context := []byte("tls13")
	verifies := func(message, signature []byte) bool {
		return circlVerifyMLDSA65Context(t, publicKey, message, context, signature)
	}
	check := func(t *testing.T, sign func(message []byte) ([]byte, CK_RV)) {
		t.Helper()
		kept, rv := sign(first)
		require.Equal(t, CKR_OK, rv)
		require.True(t, verifies(first, kept))
		again, rv := sign(first)
		require.Equal(t, CKR_OK, rv)
		assert.Equal(t, kept, again, "the same message collects the signature kept for it")

		signature, rv := sign(second)
		require.Equal(t, CKR_OK, rv)
		assert.True(t, verifies(second, signature), "the signature is over the bytes of its own call")
		assert.False(t, verifies(first, signature))
		again, rv = sign(second)
		require.Equal(t, CKR_OK, rv)
		assert.Equal(t, signature, again)
	}

	t.Run("C_Sign", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.SignInit(session, mldsaContextMechanism(context), priv))
		check(t, func(message []byte) ([]byte, CK_RV) { return m.Sign(session, message) })
		require.Equal(t, CKR_OK, m.FinishOperation(session, OperationSign))
	})
	t.Run("C_SignMessage", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		check(t, func(message []byte) ([]byte, CK_RV) { return m.SignMessage(session, message) })
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})
}

// TestSign_BackendRetryUnderAnotherMessage is the same for a key a backend
// holds, whose signatures come over the transport.
func TestSign_BackendRetryUnderAnotherMessage(t *testing.T) {
	m, session, priv := signingModuleWithRealCrypto(t)
	require.Equal(t, CKR_OK, m.SignInit(session, &Mechanism{Type: CKM_ECDSA}, priv))

	first := bytes.Repeat([]byte{1}, 32)
	kept, rv := m.Sign(session, first)
	require.Equal(t, CKR_OK, rv)
	again, rv := m.Sign(session, first)
	require.Equal(t, CKR_OK, rv)
	assert.Equal(t, kept, again)

	signature, rv := m.Sign(session, bytes.Repeat([]byte{2}, 32))
	require.Equal(t, CKR_OK, rv)
	assert.NotEqual(t, kept, signature)
}

// TestMessageBegin_RefusedWhileAMessageIsActive proves a message is active from
// its Begin on, before it has a part: a second Begin and a one-part call are
// refused and leave the context of the message as it is.
func TestMessageBegin_RefusedWhileAMessageIsActive(t *testing.T) {
	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-begin",
		parameterSetAttribute(CKP_ML_DSA_65))
	message := []byte("one message")

	require.Equal(t, CKR_OK, m.MessageSignInit(session, &Mechanism{Type: CKM_ML_DSA}, priv))
	_, rv := m.SignMessageNext(session, message, false)
	assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, rv, "a part without a Begin")

	require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("first")))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, givenContext("second")))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, givenContext("first")))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, nil))
	_, rv = m.SignMessage(session, message)
	assert.Equal(t, CKR_OPERATION_ACTIVE, rv)
	_, rv = m.SignMessage(session, message, givenContext("second"))
	assert.Equal(t, CKR_OPERATION_ACTIVE, rv)
	signature, rv := m.SignMessageNext(session, message, true)
	require.Equal(t, CKR_OK, rv)
	assert.True(t, circlVerifyMLDSA65Context(t, objectAttribute(t, m, pub, CKA_VALUE), message, []byte("first"), signature))

	// The message is active until its signature is collected.
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, nil))
	require.Equal(t, CKR_OK, m.ReleaseOperationResult(session, OperationSign))
	require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("second")))
	require.Equal(t, CKR_OK, m.MessageSignFinal(session))

	require.Equal(t, CKR_OK, m.MessageVerifyInit(session, &Mechanism{Type: CKM_ML_DSA}, pub))
	assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED,
		m.VerifyMessageNext(session, message, nil, false), "a part without a Begin")
	require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, givenContext("first")))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessageBegin(session, givenContext("second")))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessageBegin(session, nil))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessage(session, message, signature))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessage(session, message, signature, givenContext("second")))
	assert.Equal(t, CKR_OK, m.VerifyMessageNext(session, message, signature, true))
	require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, givenContext("second")))
	require.Equal(t, CKR_OK, m.MessageVerifyFinal(session))
}

// TestMessageBegin_ClassicalMechanism is the same for a mechanism that has no
// context.
func TestMessageBegin_ClassicalMechanism(t *testing.T) {
	m, session, priv := signingModuleWithRealCrypto(t)
	require.Equal(t, CKR_OK, m.MessageSignInit(session, &Mechanism{Type: CKM_ECDSA}, priv))
	require.Equal(t, CKR_OK, m.SignMessageBegin(session, nil))
	assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, nil))
	_, rv := m.SignMessageNext(session, bytes.Repeat([]byte{1}, 32), true)
	assert.Equal(t, CKR_OK, rv)
}

// TestMessageBegin_BackendKeyRefusedWhileAMessageIsActive is the same for a key
// a backend holds, which takes no context: while a message is active, a call
// that names one is told of the message, not of the context.
func TestMessageBegin_BackendKeyRefusedWhileAMessageIsActive(t *testing.T) {
	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	sess := mustSession(t, m, session)
	message, signature := []byte("one message"), []byte("signature")
	malformed := func() ([]byte, bool) { return nil, false }

	for _, multiPart := range []bool{false, true} {
		t.Run(fmt.Sprintf("a part was given: %v", multiPart), func(t *testing.T) {
			sess.SetOperationByType(OperationSign, &OperationState{
				Type: OperationSign, Mechanism: CKM_ML_DSA, CryptoOp: &SignOperation{}})
			sess.SetOperationByType(OperationVerify, &OperationState{
				Type: OperationVerify, Mechanism: CKM_ML_DSA, CryptoOp: &VerifyOperation{}})
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.SignMessageBegin(session, givenContext("first")), "no message is active")
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.VerifyMessageBegin(session, givenContext("first")), "no message is active")
			require.Equal(t, CKR_OK, m.SignMessageBegin(session, nil))
			require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, nil))
			sess.GetOperationByType(OperationSign).MultiPart = multiPart
			sess.GetOperationByType(OperationVerify).MultiPart = multiPart

			for name, parameter := range map[string]func() ([]byte, bool){
				"no context": nil, "empty context": givenContext(""), "a context": givenContext("second"), "malformed": malformed,
			} {
				assert.Equal(t, CKR_OPERATION_ACTIVE, m.SignMessageBegin(session, parameter), name)
				_, rv := m.SignMessage(session, message, parameter)
				assert.Equal(t, CKR_OPERATION_ACTIVE, rv, name)
				assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessageBegin(session, parameter), name)
				assert.Equal(t, CKR_OPERATION_ACTIVE, m.VerifyMessage(session, message, signature, parameter), name)
			}
			assert.True(t, sess.GetOperationByType(OperationSign).messageActive, "the message is left as it is")
			assert.True(t, sess.GetOperationByType(OperationVerify).messageActive, "the message is left as it is")
		})
	}
}

// TestMessageNext_RefusalEndsTheMessage proves a refused Next ends its message
// and nothing else: no later Next finishes it, and the process takes the next
// message, whose signature and verdict cover its own parts and context only.
func TestMessageNext_RefusalEndsTheMessage(t *testing.T) {
	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-refused",
		parameterSetAttribute(CKP_ML_DSA_65))
	publicKey := objectAttribute(t, m, pub, CKA_VALUE)
	message := []byte("one message")
	malformed := func() ([]byte, bool) { return nil, false }

	refusals := map[string]struct {
		parameter func() ([]byte, bool)
		want      CK_RV
	}{
		"another context":     {parameter: givenContext("second"), want: CKR_ARGUMENTS_BAD},
		"malformed parameter": {parameter: malformed, want: CKR_MECHANISM_PARAM_INVALID},
	}
	for name, refusal := range refusals {
		for _, parts := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s after %d parts", name, parts), func(t *testing.T) {
				require.Equal(t, CKR_OK, m.MessageSignInit(session, &Mechanism{Type: CKM_ML_DSA}, priv))
				require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("first")))
				for range parts {
					_, rv := m.SignMessageNext(session, []byte("stale part"), false)
					require.Equal(t, CKR_OK, rv)
				}
				_, rv := m.SignMessageNext(session, message, false, refusal.parameter)
				assert.Equal(t, refusal.want, rv)
				_, rv = m.SignMessageNext(session, message, true)
				assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, rv)

				require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("second")))
				signature, rv := m.SignMessageNext(session, message, true)
				require.Equal(t, CKR_OK, rv)
				assert.True(t, circlVerifyMLDSA65Context(t, publicKey, message, []byte("second"), signature))
				require.Equal(t, CKR_OK, m.MessageSignFinal(session))

				require.Equal(t, CKR_OK, m.MessageVerifyInit(session, &Mechanism{Type: CKM_ML_DSA}, pub))
				require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, givenContext("first")))
				for range parts {
					require.Equal(t, CKR_OK, m.VerifyMessageNext(session, []byte("stale part"), nil, false))
				}
				assert.Equal(t, refusal.want, m.VerifyMessageNext(session, message, nil, false, refusal.parameter))
				assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, m.VerifyMessageNext(session, message, signature, true))
				require.Equal(t, CKR_OK, m.VerifyMessageBegin(session, givenContext("second")))
				assert.Equal(t, CKR_OK, m.VerifyMessageNext(session, message, signature, true))
				require.Equal(t, CKR_OK, m.MessageVerifyFinal(session))
			})
		}
	}
}

// TestSignMessageNext_FailureEndsTheMessage makes the final call of a message
// fail, once before the signature is made and once in the backend. The message
// ends with its parts, so a repeated last part is not signed twice, and the
// process takes the next message.
func TestSignMessageNext_FailureEndsTheMessage(t *testing.T) {
	first, last := []byte("first part, "), []byte("last part")
	refuseLastPart := func(t *testing.T, m *Module, session SessionHandle, want CK_RV) {
		t.Helper()
		require.Equal(t, CKR_OK, m.SignMessageBegin(session, nil))
		_, rv := m.SignMessageNext(session, first, false)
		require.Equal(t, CKR_OK, rv)
		signature, rv := m.SignMessageNext(session, last, true)
		assert.Equal(t, want, rv)
		assert.Empty(t, signature)
	}
	signParts := func(t *testing.T, m *Module, session SessionHandle) []byte {
		t.Helper()
		require.Equal(t, CKR_OK, m.SignMessageBegin(session, nil), "the process takes the next message")
		_, rv := m.SignMessageNext(session, first, false)
		require.Equal(t, CKR_OK, rv)
		signature, rv := m.SignMessageNext(session, last, true)
		require.Equal(t, CKR_OK, rv)
		return signature
	}

	t.Run("without the re-authentication the key requires", func(t *testing.T) {
		m, _ := transportWatchingModule(t)
		defer m.Finalize()
		session := loginAsNormalUser(t, m)
		pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-reauthenticate",
			parameterSetAttribute(CKP_ML_DSA_65))
		require.Equal(t, CKR_OK, m.SetAttributeValue(session, priv,
			[]Attribute{NewBoolAttribute(CKA_ALWAYS_AUTHENTICATE, true)}))
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism([]byte("tls13")), priv))

		refuseLastPart(t, m, session, CKR_USER_NOT_LOGGED_IN)
		require.Equal(t, CKR_OK, m.Login(session, CKU_CONTEXT_SPECIFIC, []byte("user-pin-1234")))
		_, rv := m.SignMessageNext(session, last, true)
		assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, rv, "the message is over")

		assert.True(t, circlVerifyMLDSA65Context(t, objectAttribute(t, m, pub, CKA_VALUE),
			append(bytes.Clone(first), last...), []byte("tls13"), signParts(t, m, session)))
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("in the backend", func(t *testing.T) {
		m, client := transportWatchingModule(t)
		defer m.Finalize()
		session := loginAsNormalUser(t, m)
		priv, rv := m.CreateObject(session, signableKeyTemplate("backend-failure"))
		require.Equal(t, CKR_OK, rv)
		require.Equal(t, CKR_OK, m.MessageSignInit(session, &Mechanism{Type: CKM_RSA_PKCS}, priv))

		client.signError = errors.New("the backend is gone")
		refuseLastPart(t, m, session, CKR_FUNCTION_FAILED)
		client.signError = nil
		signParts(t, m, session)
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})
}

// TestQuantumSign_HedgeChoice starts a signature with each hedge choice, on a
// key the module signs with itself and on one a backend holds.
func TestQuantumSign_HedgeChoice(t *testing.T) {
	message, context := []byte("signed with a hedge choice"), []byte("tls13")

	m, client := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa-hedge",
		parameterSetAttribute(CKP_ML_DSA_65))
	publicKey := objectAttribute(t, m, pub, CKA_VALUE)
	mechanism := func(choice hedgeChoice) *Mechanism {
		return &Mechanism{Type: CKM_ML_DSA, Parameter: []byte{1}, TypedParameter: choice}
	}

	t.Run("in-process key hedges a required hedge", func(t *testing.T) {
		sign := func() []byte {
			require.Equal(t, CKR_OK, m.SignInit(session, mechanism(hedgeChoice{context: context, hedged: true}), priv))
			signature, rv := m.Sign(session, message)
			require.Equal(t, CKR_OK, rv)
			require.Equal(t, CKR_OK, m.FinishOperation(session, OperationSign))
			require.True(t, circlVerifyMLDSA65Context(t, publicKey, message, context, signature))
			return signature
		}
		assert.NotEqual(t, sign(), sign(), "two hedged signatures of one message differ")
	})

	t.Run("in-process key refuses a required deterministic signature", func(t *testing.T) {
		deterministic := mechanism(hedgeChoice{deterministic: true})
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.SignInit(session, deterministic, priv))
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, m.MessageSignInit(session, deterministic, priv))
	})

	t.Run("key held by a backend", func(t *testing.T) {
		remote := &Object{Class: CKO_PRIVATE_KEY, KeyType: CKK_ML_DSA, KeyID: "remote"}
		sess := mustSession(t, m, session)
		for name, choice := range map[string]hedgeChoice{
			"hedge required":         {hedged: true},
			"deterministic required": {deterministic: true},
		} {
			handled, rv := m.quantumSignInit(sess, mechanism(choice), priv, remote)
			assert.True(t, handled, "%s: the transport would drop the choice", name)
			assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, rv, name)
		}
		handled, rv := m.quantumSignInit(sess, mechanism(hedgeChoice{}), priv, remote)
		assert.False(t, handled, "a preferred hedge leaves the key to the transport")
		assert.Equal(t, CKR_OK, rv)

		remoteState := &OperationState{Type: OperationSign, Mechanism: CKM_ML_DSA, CryptoOp: &SignOperation{}}
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID,
			startQuantumMessage(sess, remoteState, false, givenContext("")))
	})

	t.Run("verification ignores the choice", func(t *testing.T) {
		remote := &Object{Class: CKO_PUBLIC_KEY, KeyType: CKK_ML_DSA, KeyID: "remote"}
		for _, choice := range []hedgeChoice{{hedged: true}, {deterministic: true}} {
			require.Equal(t, CKR_OK, m.VerifyInit(session, mechanism(choice), pub))
			require.Equal(t, CKR_OK, m.FinishOperation(session, OperationVerify))

			handled, rv := m.quantumVerifyInit(mustSession(t, m, session), mechanism(choice), pub, remote)
			assert.False(t, handled)
			assert.Equal(t, CKR_OK, rv)
		}
	})

	assert.False(t, client.signCalled, "no signature may come from the transport")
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

	t.Run("another message after a length query keeps the context it names", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		_, rv := m.SignMessage(session, []byte("message of the length query"), givenContext("named"))
		require.Equal(t, CKR_OK, rv)
		signature, rv := m.SignMessage(session, message, givenContext("named"))
		require.Equal(t, CKR_OK, rv)
		assertContext(t, signature, []byte("named"))
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("a message in parts drops the signature kept for a one-part message", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		_, rv := m.SignMessage(session, message)
		require.Equal(t, CKR_OK, rv)

		other := []byte("a message changed after the length query")
		require.Equal(t, CKR_OK, m.SignMessageBegin(session, givenContext("parts")))
		_, rv = m.SignMessage(session, message, givenContext("other"))
		assert.Equal(t, CKR_OPERATION_ACTIVE, rv, "a one-part call under another context")
		signature, rv := m.SignMessageNext(session, other, true)
		require.Equal(t, CKR_OK, rv)
		assert.True(t, circlVerifyMLDSA65Context(t, publicKey, other, []byte("parts"), signature))
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
	})

	t.Run("concurrent messages keep their own context", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, &Mechanism{Type: CKM_ML_DSA}, priv))
		var group sync.WaitGroup
		for i := range 8 {
			group.Go(func() {
				name := fmt.Sprintf("context %d", i)
				for range 10 {
					signature, rv := m.SignMessage(session, message, givenContext(name))
					if assert.Equal(t, CKR_OK, rv) {
						assert.True(t, circlVerifyMLDSA65Context(t, publicKey, message, []byte(name), signature), name)
					}
				}
			})
		}
		group.Wait()
		require.Equal(t, CKR_OK, m.MessageSignFinal(session))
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

	t.Run("a multi-part message gives one signature until it is collected", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageSignInit(session, mldsaContextMechanism(context), priv))
		require.Equal(t, CKR_OK, m.SignMessageBegin(session, nil))
		_, rv := m.SignMessageNext(session, message[:5], false, givenContext("message"))
		require.Equal(t, CKR_OK, rv)
		kept, rv := m.SignMessageNext(session, message[5:], true)
		require.Equal(t, CKR_OK, rv)
		assertContext(t, kept, []byte("message"))

		for _, part := range [][]byte{message[5:], nil} {
			again, rv := m.SignMessageNext(session, part, true, givenContext("message"))
			require.Equal(t, CKR_OK, rv)
			assert.Equal(t, kept, again)
		}

		// Naming another context ends the message and drops the signature.
		_, rv = m.SignMessageNext(session, message[5:], true, givenContext("other"))
		assert.Equal(t, CKR_ARGUMENTS_BAD, rv)
		_, rv = m.SignMessageNext(session, message[5:], true, givenContext("message"))
		assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, rv)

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
	})

	t.Run("other mechanism refuses the parameter unread", func(t *testing.T) {
		rsaState := &OperationState{Type: OperationSign, Mechanism: CKM_RSA_PKCS, CryptoOp: &SignOperation{}}
		sess := mustSession(t, m, session)
		assert.Equal(t, CKR_MECHANISM_PARAM_INVALID, startQuantumMessage(sess, rsaState, false, func() ([]byte, bool) {
			t.Error("the parameter was read")
			return nil, true
		}))
		assert.Equal(t, CKR_OK, startQuantumMessage(sess, rsaState, false, nil))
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

	t.Run("concurrent messages keep their own context", func(t *testing.T) {
		require.Equal(t, CKR_OK, m.MessageVerifyInit(session, &Mechanism{Type: CKM_ML_DSA}, pub))
		var group sync.WaitGroup
		for i := range 8 {
			named, want := string(context), CKR_OK
			if i%2 != 0 {
				named, want = fmt.Sprintf("context %d", i), CKR_SIGNATURE_INVALID
			}
			group.Go(func() {
				for range 10 {
					assert.Equal(t, want, m.VerifyMessage(session, message, signature, givenContext(named)), named)
				}
			})
		}
		group.Wait()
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
