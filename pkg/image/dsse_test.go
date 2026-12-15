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

package image

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPAE(t *testing.T) {
	// The DSSE protocol's test vector.
	assert.Equal(t,
		"DSSEv1 29 http://example.com/HelloWorld 11 hello world",
		string(PAE("http://example.com/HelloWorld", []byte("hello world"))))
	assert.Equal(t, "DSSEv1 0  0 ", string(PAE("", nil)))
}

func TestSignatureInput_ECDSAHashFollowsCurve(t *testing.T) {
	message := []byte("pae")
	tests := map[string]struct {
		curve elliptic.Curve
		hash  crypto.Hash
	}{
		"P-256": {curve: elliptic.P256(), hash: crypto.SHA256},
		"P-384": {curve: elliptic.P384(), hash: crypto.SHA384},
		"P-521": {curve: elliptic.P521(), hash: crypto.SHA512},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			require.NoError(t, err)
			digest, hash, err := signatureInput(key.Public(), message)
			require.NoError(t, err)
			assert.Equal(t, tt.hash, hash)
			assert.Len(t, digest, tt.hash.Size())
		})
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	digest, hash, err := signatureInput(rsaKey.Public(), message)
	require.NoError(t, err)
	assert.Equal(t, crypto.SHA256, hash, "RSA keeps SHA-256 (PKCS#1 v1.5)")
	assert.Len(t, digest, crypto.SHA256.Size())

	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	digest, hash, err = signatureInput(p224.Public(), message)
	require.NoError(t, err)
	assert.Equal(t, crypto.SHA256, hash, "P-224 keeps SHA-256")
	assert.Len(t, digest, crypto.SHA256.Size())

	_, _, err = signatureInput(&ecdsa.PublicKey{}, message)
	require.ErrorIs(t, err, ErrUnsupportedKey, "an unknown curve is refused")
}

func TestSignEnvelope(t *testing.T) {
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	for name, key := range signerKeys(t) {
		t.Run(name, func(t *testing.T) {
			env, err := signEnvelope(key, PayloadTypeInToto, payload)
			require.NoError(t, err)
			assert.Equal(t, PayloadTypeInToto, env.PayloadType)
			assert.Equal(t, payload, env.Payload)
			require.Len(t, env.Signatures, 1)
			require.NoError(t, verifyEnvelope(env, key.Public()))

			tampered := *env
			tampered.Payload = []byte(`{"_type":"tampered"}`)
			require.ErrorIs(t, verifyEnvelope(&tampered, key.Public()), ErrSignatureInvalid)

			retyped := *env
			retyped.PayloadType = "application/json"
			require.ErrorIs(t, verifyEnvelope(&retyped, key.Public()), ErrSignatureInvalid,
				"the payload type is signed")
		})
	}
}

func TestSignEnvelope_Errors(t *testing.T) {
	// An ECDH key agreement key: no signature algorithm accepts it.
	exchange, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)

	env, err := signEnvelope(failingSigner{public: exchange.PublicKey()}, PayloadTypeInToto, []byte("{}"))
	require.ErrorIs(t, err, ErrUnsupportedKey)
	assert.Nil(t, env)

	env, err = signEnvelope(failingSigner{public: newECDSAKey(t).Public()}, PayloadTypeInToto, []byte("{}"))
	require.ErrorIs(t, err, ErrSigningFailed)
	require.ErrorIs(t, err, errTestSigner)
	assert.Nil(t, env)
}

func TestVerifyEnvelope_Errors(t *testing.T) {
	key := newECDSAKey(t)
	env, err := signEnvelope(key, PayloadTypeInToto, []byte("{}"))
	require.NoError(t, err)

	require.ErrorIs(t, verifyEnvelope(env, newECDSAKey(t).Public()), ErrSignatureInvalid, "wrong key")
	require.ErrorIs(t, verifyEnvelope(env, newRSAKey(t).Public()), ErrSignatureInvalid, "wrong key type")
	require.ErrorIs(t, verifyEnvelope(env, "not a key"), ErrUnsupportedKey)

	unsigned := *env
	unsigned.Signatures = nil
	require.ErrorIs(t, verifyEnvelope(&unsigned, key.Public()), ErrInvalidEnvelope)
}

func TestVerifyEnvelope_AnySignature(t *testing.T) {
	key := newEd25519Key(t)
	env, err := signEnvelope(key, PayloadTypeInToto, []byte("{}"))
	require.NoError(t, err)

	env.Signatures = append([]EnvelopeSignature{{KeyID: "other", Sig: []byte("garbage")}}, env.Signatures...)
	require.NoError(t, verifyEnvelope(env, key.Public()), "one valid signature suffices")

	env.Signatures = env.Signatures[:1]
	require.ErrorIs(t, verifyEnvelope(env, key.Public()), ErrSignatureInvalid)
}

func TestVerifyEnvelope_ECDSALegacySHA256(t *testing.T) {
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	for name, curve := range map[string]elliptic.Curve{"P-384": elliptic.P384(), "P-521": elliptic.P521()} {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			sig, err := ecdsa.SignASN1(rand.Reader, key, sha256Sum(PAE(PayloadTypeInToto, payload)))
			require.NoError(t, err)
			env := &Envelope{PayloadType: PayloadTypeInToto, Payload: payload, Signatures: []EnvelopeSignature{{Sig: sig}}}
			require.NoError(t, verifyEnvelope(env, key.Public()), "a SHA-256 signature made before the per-curve digest still verifies")

			env.Payload = []byte(`{}`)
			require.ErrorIs(t, verifyEnvelope(env, key.Public()), ErrSignatureInvalid)
		})
	}
}

func TestVerifyEnvelope_P224SHA256(t *testing.T) {
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sha256Sum(PAE(PayloadTypeInToto, payload)))
	require.NoError(t, err)
	env := &Envelope{PayloadType: PayloadTypeInToto, Payload: payload, Signatures: []EnvelopeSignature{{Sig: sig}}}
	require.NoError(t, verifyEnvelope(env, key.Public()), "a P-224 envelope signed with SHA-256 still verifies")

	env.Payload = []byte(`{}`)
	require.ErrorIs(t, verifyEnvelope(env, key.Public()), ErrSignatureInvalid)
}

func TestParseEnvelope_Invalid(t *testing.T) {
	tests := map[string]string{
		"not json":           "{",
		"bad base64 payload": `{"payloadType":"application/vnd.in-toto+json","payload":"!!"}`,
		"wrong payload type": `{"payloadType":"application/json","payload":"e30="}`,
		"no payload type":    `{"payload":"e30="}`,
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			env, err := parseEnvelope([]byte(data))
			require.ErrorIs(t, err, ErrInvalidEnvelope)
			assert.Nil(t, env)
		})
	}
}

func TestNewStatement(t *testing.T) {
	statement, err := newStatement("gcr.io/image", testSHA256, PredicateTypeCosign, json.RawMessage(`{"Data":""}`))
	require.NoError(t, err)
	assert.Equal(t, StatementTypeV1, statement.Type)
	assert.Equal(t, []Subject{{Name: "gcr.io/image", Digest: map[string]string{"sha256": strings.Repeat("ab", 32)}}}, statement.Subject)
	assert.Equal(t, PredicateTypeCosign, statement.PredicateType)
	assert.True(t, statement.names(testSHA256))

	data, err := json.Marshal(statement)
	require.NoError(t, err)
	parsed, err := parseStatement(data)
	require.NoError(t, err)
	assert.Equal(t, statement, parsed)
}

func TestNewStatement_InvalidDigest(t *testing.T) {
	statement, err := newStatement("gcr.io/image", "sha256:abc", PredicateTypeCosign, nil)
	require.ErrorIs(t, err, ErrInvalidDigest)
	assert.Nil(t, statement)
}

func TestParseStatement(t *testing.T) {
	// Older cosign releases write in-toto v0.1 statements.
	statement, err := parseStatement([]byte(`{
		"_type": "https://in-toto.io/Statement/v0.1",
		"subject": [{"name": "gcr.io/image", "digest": {"sha256": "` + strings.Repeat("ab", 32) + `"}}],
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {}
	}`))
	require.NoError(t, err)
	assert.Equal(t, "https://slsa.dev/provenance/v0.2", statement.PredicateType)
	assert.True(t, statement.names(testSHA256))
}

func TestParseStatement_Invalid(t *testing.T) {
	subject := `"subject":[{"name":"image","digest":{"sha256":"` + strings.Repeat("ab", 32) + `"}}]`
	tests := map[string]string{
		"not json":          "[",
		"unknown type":      `{"_type":"https://in-toto.io/Statement/v2",` + subject + `,"predicateType":"p"}`,
		"no type":           `{` + subject + `,"predicateType":"p"}`,
		"no subject":        `{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"p"}`,
		"no predicate type": `{"_type":"https://in-toto.io/Statement/v1",` + subject + `}`,
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			statement, err := parseStatement([]byte(data))
			require.ErrorIs(t, err, ErrInvalidStatement)
			assert.Nil(t, statement)
		})
	}
}

func TestStatement_Names(t *testing.T) {
	statement := &Statement{Subject: []Subject{
		{Name: "a", Digest: map[string]string{"sha512": strings.Repeat("cd", 64)}},
		{Name: "b", Digest: map[string]string{"sha256": strings.Repeat("ab", 32)}},
	}}
	assert.True(t, statement.names(testSHA256))
	assert.True(t, statement.names(testSHA512))
	assert.False(t, statement.names("sha256:"+strings.Repeat("ef", 32)))
	assert.False(t, statement.names("sha256:abc"))
}
