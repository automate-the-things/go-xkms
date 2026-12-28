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

package module

import (
	"crypto/fips140"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	circlslhdsa "github.com/cloudflare/circl/sign/slhdsa"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/quantum/slhdsa"
)

// slhdsaCase names one FIPS 205 parameter set in each vocabulary a test needs:
// the CKP_ constant a caller states, the ID the circl oracle takes, and the
// sizes FIPS 205 Table 2 gives, written out so that no implementation supplies
// its own expected value.
type slhdsaCase struct {
	parameterSet  ParameterSetType
	circlID       circlslhdsa.ID
	publicKeySize int
	signatureSize int
	// fast marks the sets the tests sign with. The small-signature sets take
	// seconds per signature; TestSLHDSAParameterSetTable checks that each of
	// them reaches its own circl set, and the ACVP cases verify with one.
	fast bool
}

var slhdsaCases = []slhdsaCase{
	{CKP_SLH_DSA_SHA2_128S, circlslhdsa.SHA2_128s, 32, 7856, false},
	{CKP_SLH_DSA_SHAKE_128S, circlslhdsa.SHAKE_128s, 32, 7856, false},
	{CKP_SLH_DSA_SHA2_128F, circlslhdsa.SHA2_128f, 32, 17088, true},
	{CKP_SLH_DSA_SHAKE_128F, circlslhdsa.SHAKE_128f, 32, 17088, true},
	{CKP_SLH_DSA_SHA2_192S, circlslhdsa.SHA2_192s, 48, 16224, false},
	{CKP_SLH_DSA_SHAKE_192S, circlslhdsa.SHAKE_192s, 48, 16224, false},
	{CKP_SLH_DSA_SHA2_192F, circlslhdsa.SHA2_192f, 48, 35664, true},
	{CKP_SLH_DSA_SHAKE_192F, circlslhdsa.SHAKE_192f, 48, 35664, true},
	{CKP_SLH_DSA_SHA2_256S, circlslhdsa.SHA2_256s, 64, 29792, false},
	{CKP_SLH_DSA_SHAKE_256S, circlslhdsa.SHAKE_256s, 64, 29792, false},
	{CKP_SLH_DSA_SHA2_256F, circlslhdsa.SHA2_256f, 64, 49856, true},
	{CKP_SLH_DSA_SHAKE_256F, circlslhdsa.SHAKE_256f, 64, 49856, true},
}

// TestSLHDSAParameterSetTable checks all twelve CKP_ constants against circl's
// set names and the FIPS 205 sizes, without the cost of signing with each.
func TestSLHDSAParameterSetTable(t *testing.T) {
	require.Len(t, slhdsaSetByParameterSet, len(slhdsaCases))
	require.Len(t, slhdsaParameterSetSpecs, len(slhdsaCases))

	for _, tc := range slhdsaCases {
		t.Run(tc.circlID.String(), func(t *testing.T) {
			set, ok := slhdsaSetByParameterSet[tc.parameterSet]
			require.True(t, ok)
			assert.Equal(t, tc.circlID.String(), set.String())
			assert.Equal(t, tc.publicKeySize, set.PublicKeySize())
			assert.Equal(t, tc.signatureSize, set.SignatureSize())

			spec, ok := slhdsaParameterSetSpecs[tc.parameterSet]
			require.True(t, ok)
			assert.Equal(t, tc.parameterSet, spec.parameterSet)
			assert.Equal(t, CKK_SLH_DSA, spec.keyType)
		})
	}
}

// circlVerifySLHDSA is the oracle: circl called directly, sharing neither the
// module's code nor the pkg/quantum/slhdsa wrapper's.
func circlVerifySLHDSA(t *testing.T, id circlslhdsa.ID, publicKey, message, signature, contextString []byte) bool {
	t.Helper()
	key := circlslhdsa.PublicKey{ID: id}
	require.NoError(t, key.UnmarshalBinary(publicKey))
	return circlslhdsa.Verify(&key, circlslhdsa.NewMessage(message), signature, contextString)
}

// skipSLHDSAUnderFIPS skips a test that needs a working SLH-DSA key when the
// process runs in FIPS mode, where the module refuses it.
// TestSLHDSAIsRefusedInFIPSMode covers that regime.
func skipSLHDSAUnderFIPS(t *testing.T) {
	t.Helper()
	if fips140.Enabled() {
		t.Skip("SLH-DSA is refused in FIPS mode; see TestSLHDSAIsRefusedInFIPSMode")
	}
}

// slhdsaVector is one NIST ACVP SLH-DSA-sigVer case.
type slhdsaVector struct {
	parameterSet                           ParameterSetType
	publicKey, contextString, message, sig []byte
}

// passingSLHDSAVectors returns the ACVP cases NIST marks as valid signatures.
func passingSLHDSAVectors(t *testing.T) []slhdsaVector {
	t.Helper()

	raw, err := os.ReadFile("../../quantum/slhdsa/testdata/acvp-sigver-sha2-128s.json")
	require.NoError(t, err)
	var file struct {
		ParameterSet string `json:"parameterSet"`
		Tests        []struct {
			TestPassed bool   `json:"testPassed"`
			PK         string `json:"pk"`
			Context    string `json:"context"`
			Message    string `json:"message"`
			Signature  string `json:"signature"`
		} `json:"tests"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Equal(t, "SLH-DSA-SHA2-128s", file.ParameterSet)

	decode := func(field string) []byte {
		decoded, err := hex.DecodeString(field)
		require.NoError(t, err)
		return decoded
	}
	var vectors []slhdsaVector
	for _, tc := range file.Tests {
		if !tc.TestPassed {
			continue
		}
		vectors = append(vectors, slhdsaVector{
			parameterSet:  CKP_SLH_DSA_SHA2_128S,
			publicKey:     decode(tc.PK),
			contextString: decode(tc.Context),
			message:       decode(tc.Message),
			sig:           decode(tc.Signature),
		})
	}
	require.NotEmpty(t, vectors, "the vector file holds no valid signature")
	return vectors
}

// importSLHDSAPublicKey creates a public key object from bytes another
// implementation made.
func importSLHDSAPublicKey(t *testing.T, m *Module, session SessionHandle, value []byte, extra ...Attribute) ObjectHandle {
	t.Helper()
	handle, rv := m.CreateObject(session, append([]Attribute{
		NewUint32Attribute(CKA_CLASS, uint32(CKO_PUBLIC_KEY)),
		NewUint32Attribute(CKA_KEY_TYPE, uint32(CKK_SLH_DSA)),
		NewStringAttribute(CKA_LABEL, "slhdsa-imported"),
		NewAttribute(CKA_VALUE, value),
		NewBoolAttribute(CKA_VERIFY, true),
		NewBoolAttribute(CKA_TOKEN, false),
	}, extra...))
	require.Equal(t, CKR_OK, rv)
	return handle
}

// slhdsaMechanism is CKM_SLH_DSA with a CK_SIGN_ADDITIONAL_CONTEXT.
func slhdsaMechanism(variant HedgeType, contextString []byte) *Mechanism {
	return &Mechanism{
		Type:           CKM_SLH_DSA,
		TypedParameter: &SignAdditionalContextParams{HedgeVariant: variant, Context: contextString},
	}
}

// TestSLHDSAThroughModule drives SLH-DSA through the calls an application makes
// and judges the result with an implementation outside this module.
func TestSLHDSAThroughModule(t *testing.T) {
	skipSLHDSAUnderFIPS(t)

	m, client := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	message := []byte("signed by the token, judged by circl")

	t.Run("C_GetMechanismList offers the implemented mechanisms only", func(t *testing.T) {
		mechs, rv := m.GetMechanismList(0)
		require.Equal(t, CKR_OK, rv)
		assert.Contains(t, mechs, CKM_SLH_DSA_KEY_PAIR_GEN)
		assert.Contains(t, mechs, CKM_SLH_DSA)
		for _, mech := range []MechanismType{
			CKM_HASH_SLH_DSA, CKM_HASH_SLH_DSA_SHA256, CKM_HASH_SLH_DSA_SHAKE256,
			CKM_HSS_KEY_PAIR_GEN, CKM_HSS, CKM_XMSS_KEY_PAIR_GEN, CKM_XMSS,
			CKM_XMSSMT_KEY_PAIR_GEN, CKM_XMSSMT,
		} {
			assert.NotContains(t, mechs, mech, GetMechanismName(mech))
		}
	})

	for _, tc := range slhdsaCases {
		if !tc.fast {
			continue
		}
		t.Run(tc.circlID.String(), func(t *testing.T) {
			pub, priv := generatePQCKeyPair(t, m, session, CKM_SLH_DSA_KEY_PAIR_GEN, "slhdsa",
				parameterSetAttribute(tc.parameterSet))
			publicKey := objectAttribute(t, m, pub, CKA_VALUE)
			require.Len(t, publicKey, tc.publicKeySize)

			require.Equal(t, CKR_OK, m.SignInit(session, &Mechanism{Type: CKM_SLH_DSA}, priv))
			signature, rv := m.Sign(session, message)
			require.Equal(t, CKR_OK, rv)
			require.Len(t, signature, tc.signatureSize)
			assert.True(t, circlVerifySLHDSA(t, tc.circlID, publicKey, message, signature, nil),
				"circl must accept the token's signature")
			// C_Sign keeps its operation for a length query; the C entry point
			// ends it once the caller has the signature.
			m.FinishOperation(session, OperationSign)

			require.Equal(t, CKR_OK, m.VerifyInit(session, &Mechanism{Type: CKM_SLH_DSA}, pub))
			assert.Equal(t, CKR_OK, m.Verify(session, message, signature))
		})
	}

	t.Run("an imported reference-vector public key verifies its signature", func(t *testing.T) {
		for _, vector := range passingSLHDSAVectors(t) {
			key := importSLHDSAPublicKey(t, m, session, vector.publicKey, parameterSetAttribute(vector.parameterSet))
			mechanism := slhdsaMechanism(CKH_HEDGE_PREFERRED, vector.contextString)

			require.Equal(t, CKR_OK, m.VerifyInit(session, mechanism, key))
			assert.Equal(t, CKR_OK, m.Verify(session, vector.message, vector.sig))

			require.NoError(t, m.VerifySignatureInit(session, mechanism, key, vector.sig))
			assert.NoError(t, m.VerifySignature(session, vector.message))

			// The same signature under no context is another statement.
			require.Equal(t, CKR_OK, m.VerifyInit(session, &Mechanism{Type: CKM_SLH_DSA}, key))
			assert.Equal(t, CKR_SIGNATURE_INVALID, m.Verify(session, vector.message, vector.sig))
		}
	})

	assert.False(t, client.signCalled, "no SLH-DSA signature may come from the transport")
	assert.False(t, client.verifyCalled, "no SLH-DSA verification may be answered by the transport")
}

// slhdsaTestKey generates one key pair of the fastest set.
func slhdsaTestKey(t *testing.T, m *Module, session SessionHandle) (pub, priv ObjectHandle) {
	t.Helper()
	return generatePQCKeyPair(t, m, session, CKM_SLH_DSA_KEY_PAIR_GEN, "slhdsa",
		parameterSetAttribute(CKP_SLH_DSA_SHA2_128F))
}

// TestSLHDSAMultiPart checks that C_SignUpdate and C_VerifyUpdate sign and
// verify the concatenation of the parts.
func TestSLHDSAMultiPart(t *testing.T) {
	skipSLHDSAUnderFIPS(t)

	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := slhdsaTestKey(t, m, session)
	contextString := []byte("multi-part")
	mechanism := slhdsaMechanism(CKH_HEDGE_REQUIRED, contextString)

	require.Equal(t, CKR_OK, m.SignInit(session, mechanism, priv))
	require.Equal(t, CKR_OK, m.SignUpdate(session, []byte("first part, ")))
	require.Equal(t, CKR_OK, m.SignUpdate(session, []byte("second part")))
	signature, rv := m.SignFinal(session)
	require.Equal(t, CKR_OK, rv)
	assert.True(t, circlVerifySLHDSA(t, circlslhdsa.SHA2_128f, objectAttribute(t, m, pub, CKA_VALUE),
		[]byte("first part, second part"), signature, contextString))

	require.Equal(t, CKR_OK, m.VerifyInit(session, mechanism, pub))
	require.Equal(t, CKR_OK, m.VerifyUpdate(session, []byte("first part, second ")))
	require.Equal(t, CKR_OK, m.VerifyUpdate(session, []byte("part")))
	assert.Equal(t, CKR_OK, m.VerifyFinal(session, signature))

	require.NoError(t, m.VerifySignatureInit(session, mechanism, pub, signature))
	require.NoError(t, m.VerifySignatureUpdate(session, []byte("first part, ")))
	require.NoError(t, m.VerifySignatureUpdate(session, []byte("second part")))
	assert.NoError(t, m.VerifySignatureFinal(session))
}

// TestSLHDSARejectsWhatWasNotSigned checks each input of a verification: the
// message, the signature, its length, the context string and the key.
func TestSLHDSARejectsWhatWasNotSigned(t *testing.T) {
	skipSLHDSAUnderFIPS(t)

	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := slhdsaTestKey(t, m, session)
	otherPub, _ := slhdsaTestKey(t, m, session)
	message, contextString := []byte("message"), []byte("context")
	mechanism := slhdsaMechanism(CKH_HEDGE_PREFERRED, contextString)

	require.Equal(t, CKR_OK, m.SignInit(session, mechanism, priv))
	signature, rv := m.Sign(session, message)
	require.Equal(t, CKR_OK, rv)
	require.Equal(t, CKR_OK, m.VerifyInit(session, mechanism, pub))
	require.Equal(t, CKR_OK, m.Verify(session, message, signature), "the unaltered input must verify")

	altered := copyBytes(signature)
	altered[len(altered)/2] ^= 0x01

	for _, tc := range []struct {
		name      string
		mechanism *Mechanism
		key       ObjectHandle
		message   []byte
		signature []byte
	}{
		{"altered message", mechanism, pub, []byte("massage"), signature},
		{"altered signature", mechanism, pub, message, altered},
		{"truncated signature", mechanism, pub, message, signature[:len(signature)-1]},
		{"another context", slhdsaMechanism(CKH_HEDGE_PREFERRED, []byte("other")), pub, message, signature},
		{"no context", &Mechanism{Type: CKM_SLH_DSA}, pub, message, signature},
		{"another key", mechanism, otherPub, message, signature},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, CKR_OK, m.VerifyInit(session, tc.mechanism, tc.key))
			rv := m.Verify(session, tc.message, tc.signature)
			assert.Contains(t, []CK_RV{CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE}, rv)

			err := m.VerifySignatureInit(session, tc.mechanism, tc.key, tc.signature)
			if err == nil {
				err = m.VerifySignature(session, tc.message)
			}
			assert.Contains(t, []CK_RV{CKR_SIGNATURE_INVALID, CKR_SIGNATURE_LEN_RANGE}, FromError(err))
		})
	}
}

// TestSLHDSAKeyGenerationNeedsAParameterSet checks that no set is ever assumed.
func TestSLHDSAKeyGenerationNeedsAParameterSet(t *testing.T) {
	skipSLHDSAUnderFIPS(t)

	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)

	for _, tc := range []struct {
		name string
		set  []Attribute
	}{
		{"none stated", nil},
		{"zero", []Attribute{parameterSetAttribute(0)}},
		{"past the last FIPS 205 set", []Attribute{parameterSetAttribute(CKP_SLH_DSA_SHAKE_256F + 1)}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			template := append([]Attribute{NewBoolAttribute(CKA_TOKEN, false)}, tc.set...)
			_, _, rv := m.GenerateKeyPair(session, NewMechanism(CKM_SLH_DSA_KEY_PAIR_GEN), template, template)
			assert.NotEqual(t, CKR_OK, rv)
			assert.NotEqual(t, CKR_GENERAL_ERROR, rv, "the refusal must name its cause")
		})
	}
}

// TestSLHDSAInitRefusals checks that C_SignInit, C_VerifyInit and
// C_VerifySignatureInit refuse what they cannot honour, and leave no operation
// active behind the refusal.
func TestSLHDSAInitRefusals(t *testing.T) {
	skipSLHDSAUnderFIPS(t)

	m, client := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := slhdsaTestKey(t, m, session)
	mldsaPub, mldsaPriv := generatePQCKeyPair(t, m, session, CKM_ML_DSA_KEY_PAIR_GEN, "mldsa",
		parameterSetAttribute(CKP_ML_DSA_44))
	publicKey := objectAttribute(t, m, pub, CKA_VALUE)
	plain := &Mechanism{Type: CKM_SLH_DSA}

	requireSignRefusal := func(t *testing.T, want CK_RV, mechanism *Mechanism, key ObjectHandle) {
		t.Helper()
		assert.Equal(t, want, m.SignInit(session, mechanism, key), "C_SignInit")
		assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, m.FinishOperation(session, OperationSign))
	}
	requireVerifyRefusal := func(t *testing.T, want CK_RV, mechanism *Mechanism, key ObjectHandle) {
		t.Helper()
		assert.Equal(t, want, m.VerifyInit(session, mechanism, key), "C_VerifyInit")
		assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, m.FinishOperation(session, OperationVerify))
		assert.Equal(t, want, FromError(m.VerifySignatureInit(session, mechanism, key, make([]byte, 17088))),
			"C_VerifySignatureInit")
		assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, FromError(m.VerifySignature(session, []byte("message"))))
	}

	for _, tc := range []struct {
		name      string
		mechanism *Mechanism
	}{
		{"raw parameter bytes", &Mechanism{Type: CKM_SLH_DSA, Parameter: []byte{0x01}}},
		{"another mechanism's parameter", &Mechanism{Type: CKM_SLH_DSA, TypedParameter: &EdDSAParams{}}},
		{"nil typed parameter", &Mechanism{Type: CKM_SLH_DSA, TypedParameter: (*SignAdditionalContextParams)(nil)}},
		{"context over 255 bytes", slhdsaMechanism(CKH_HEDGE_PREFERRED, make([]byte, 256))},
		{"undefined hedge variant", slhdsaMechanism(CKH_DETERMINISTIC_REQUIRED+1, nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			requireSignRefusal(t, CKR_MECHANISM_PARAM_INVALID, tc.mechanism, priv)
			requireVerifyRefusal(t, CKR_MECHANISM_PARAM_INVALID, tc.mechanism, pub)
		})
	}

	t.Run("deterministic signing", func(t *testing.T) {
		deterministic := slhdsaMechanism(CKH_DETERMINISTIC_REQUIRED, nil)
		requireSignRefusal(t, CKR_MECHANISM_PARAM_INVALID, deterministic, priv)

		// How the signer chose its nonce is nothing a verifier can check.
		require.Equal(t, CKR_OK, m.VerifyInit(session, deterministic, pub))
		require.Equal(t, CKR_OK, m.FinishOperation(session, OperationVerify))
	})

	t.Run("a context of exactly 255 bytes is accepted", func(t *testing.T) {
		longest := slhdsaMechanism(CKH_HEDGE_PREFERRED, make([]byte, 255))
		require.Equal(t, CKR_OK, m.SignInit(session, longest, priv))
		require.Equal(t, CKR_OK, m.FinishOperation(session, OperationSign))
	})

	t.Run("a key of another type", func(t *testing.T) {
		// CKP_ML_DSA_44 and CKP_SLH_DSA_SHA2_128S are the same number, so an
		// unchecked key type would read one algorithm's set as the other's.
		requireSignRefusal(t, CKR_KEY_TYPE_INCONSISTENT, plain, mldsaPriv)
		requireVerifyRefusal(t, CKR_KEY_TYPE_INCONSISTENT, plain, mldsaPub)
	})

	t.Run("a key without a parameter set", func(t *testing.T) {
		requireVerifyRefusal(t, CKR_MECHANISM_PARAM_INVALID, plain,
			importSLHDSAPublicKey(t, m, session, publicKey))
	})

	t.Run("a key with an unknown parameter set", func(t *testing.T) {
		requireVerifyRefusal(t, CKR_MECHANISM_PARAM_INVALID, plain,
			importSLHDSAPublicKey(t, m, session, publicKey, parameterSetAttribute(CKP_SLH_DSA_SHAKE_256F+1)))
	})

	t.Run("a key of another set's size", func(t *testing.T) {
		requireVerifyRefusal(t, CKR_KEY_SIZE_RANGE, plain,
			importSLHDSAPublicKey(t, m, session, publicKey, parameterSetAttribute(CKP_SLH_DSA_SHA2_256F)))
	})

	assert.False(t, client.signCalled, "a refused C_SignInit must not reach the transport")
	assert.False(t, client.verifyCalled, "a refused C_VerifyInit must not reach the transport")
}

// TestHashBasedMechanismsWithoutAnImplementationAreRefused calls the mechanisms
// that stay unadvertised by their raw constants.
func TestHashBasedMechanismsWithoutAnImplementationAreRefused(t *testing.T) {
	skipSLHDSAUnderFIPS(t)

	m, client := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)
	pub, priv := slhdsaTestKey(t, m, session)

	for _, mech := range []MechanismType{
		CKM_HASH_SLH_DSA,
		CKM_HASH_SLH_DSA_SHA224, CKM_HASH_SLH_DSA_SHA256,
		CKM_HASH_SLH_DSA_SHA384, CKM_HASH_SLH_DSA_SHA512,
		CKM_HASH_SLH_DSA_SHA3_224, CKM_HASH_SLH_DSA_SHA3_256,
		CKM_HASH_SLH_DSA_SHA3_384, CKM_HASH_SLH_DSA_SHA3_512,
		CKM_HASH_SLH_DSA_SHAKE128, CKM_HASH_SLH_DSA_SHAKE256,
		CKM_HSS, CKM_XMSS, CKM_XMSSMT,
	} {
		t.Run(GetMechanismName(mech), func(t *testing.T) {
			assert.NotEqual(t, CKR_OK, m.SignInit(session, &Mechanism{Type: mech}, priv), "C_SignInit")
			assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, m.FinishOperation(session, OperationSign))
			assert.NotEqual(t, CKR_OK, m.VerifyInit(session, &Mechanism{Type: mech}, pub), "C_VerifyInit")
			assert.Equal(t, CKR_OPERATION_NOT_INITIALIZED, m.FinishOperation(session, OperationVerify))
			assert.Error(t, m.VerifySignatureInit(session, &Mechanism{Type: mech}, pub, make([]byte, 17088)),
				"C_VerifySignatureInit")
		})
	}

	for _, mech := range []MechanismType{CKM_HSS_KEY_PAIR_GEN, CKM_XMSS_KEY_PAIR_GEN, CKM_XMSSMT_KEY_PAIR_GEN} {
		t.Run(GetMechanismName(mech), func(t *testing.T) {
			template := []Attribute{NewBoolAttribute(CKA_TOKEN, false), parameterSetAttribute(1)}
			_, _, rv := m.GenerateKeyPair(session, NewMechanism(mech), template, template)
			assert.NotEqual(t, CKR_OK, rv)
		})
	}

	assert.False(t, client.signCalled, "a refused C_SignInit must not reach the transport")
	assert.False(t, client.verifyCalled, "a refused C_VerifyInit must not reach the transport")
}

// TestSLHDSAIsRefusedInFIPSMode checks that FIPS mode withdraws the mechanisms
// from the list and from use, also for a key made before.
func TestSLHDSAIsRefusedInFIPSMode(t *testing.T) {
	m, _ := transportWatchingModule(t)
	defer m.Finalize()
	session := loginAsNormalUser(t, m)

	var pub, priv ObjectHandle
	if !fips140.Enabled() {
		pub, priv = slhdsaTestKey(t, m, session)
	}
	withFIPSMode(t, true)

	assert.NotContains(t, defaultMechanismInfo(), CKM_SLH_DSA_KEY_PAIR_GEN)
	assert.NotContains(t, defaultMechanismInfo(), CKM_SLH_DSA)

	template := []Attribute{NewBoolAttribute(CKA_TOKEN, false), parameterSetAttribute(CKP_SLH_DSA_SHA2_128F)}
	_, _, rv := m.GenerateKeyPair(session, NewMechanism(CKM_SLH_DSA_KEY_PAIR_GEN), template, template)
	assert.Equal(t, CKR_MECHANISM_INVALID, rv, "C_GenerateKeyPair")

	if fips140.Enabled() {
		return // No key could be made to sign or verify with.
	}
	plain := &Mechanism{Type: CKM_SLH_DSA}
	assert.Equal(t, CKR_MECHANISM_INVALID, m.SignInit(session, plain, priv), "C_SignInit")
	assert.Equal(t, CKR_MECHANISM_INVALID, m.VerifyInit(session, plain, pub), "C_VerifyInit")
	assert.Equal(t, CKR_MECHANISM_INVALID,
		FromError(m.VerifySignatureInit(session, plain, pub, make([]byte, 17088))), "C_VerifySignatureInit")
}

// TestSLHDSAErrorNamesItsCause checks the CK_RV given to each failure of the
// implementation, and that the cause stays readable.
func TestSLHDSAErrorNamesItsCause(t *testing.T) {
	for _, tc := range []struct {
		cause error
		want  CK_RV
	}{
		{slhdsa.ErrFIPSMode, CKR_MECHANISM_INVALID},
		{slhdsa.ErrInvalidParameterSet, CKR_PARAMETER_SET_NOT_SUPPORTED},
		{slhdsa.ErrNotInitialized, CKR_FUNCTION_FAILED},
	} {
		err := slhdsaError(CKR_FUNCTION_FAILED, "operation", tc.cause)
		assert.Equal(t, tc.want, FromError(err))
		assert.ErrorIs(t, err, tc.cause)
	}
}
