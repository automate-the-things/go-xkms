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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

func TestEnvelopeAlgorithm_ECDSAHashFollowsCurve(t *testing.T) {
	tests := map[string]struct {
		curve elliptic.Curve
		name  cryptoagility.Name
	}{
		"P-224 keeps SHA-256": {curve: elliptic.P224(), name: nameES256},
		"P-256":               {curve: elliptic.P256(), name: nameES256},
		"P-384":               {curve: elliptic.P384(), name: nameES384},
		"P-521":               {curve: elliptic.P521(), name: cryptoagility.Name(types.SigECDSAWithSHA512)},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(tt.curve, rand.Reader)
			require.NoError(t, err)
			algorithm, err := envelopeAlgorithm(key.Public())
			require.NoError(t, err)
			assert.Equal(t, tt.name, algorithm)
		})
	}

	algorithm, err := envelopeAlgorithm(newRSAKey(t).Public())
	require.NoError(t, err)
	assert.Equal(t, nameRSA256, algorithm, "RSA keeps SHA-256 (PKCS#1 v1.5)")

	algorithm, err = envelopeAlgorithm(newEd25519Key(t).Public())
	require.NoError(t, err)
	assert.Equal(t, nameEd25519, algorithm)

	_, err = envelopeAlgorithm(&ecdsa.PublicKey{})
	require.ErrorIs(t, err, ErrUnsupportedKey, "an unknown curve is refused")
}

// TestVerifyImageEnvelope_NamedAlgorithm pins that a statement that names
// its algorithm is not verified as an older one: SHA-256 on P-384 verifies
// only for a statement that names none.
func TestVerifyImageEnvelope_NamedAlgorithm(t *testing.T) {
	key := newP384Key(t)
	for payload, want := range map[string]error{
		`{}`:                                    nil,
		`{"signatureAlgorithm":"ECDSA-SHA256"}`: nil,
		`{"signatureAlgorithm":"ECDSA-SHA384"}`: ErrSignatureInvalid,
	} {
		sig, err := ecdsa.SignASN1(rand.Reader, key, sha256Sum(dsse.PAE(dsse.PayloadTypeInToto, []byte(payload))))
		require.NoError(t, err)
		env := &dsse.Envelope{PayloadType: dsse.PayloadTypeInToto, Payload: []byte(payload), Signatures: []dsse.Signature{{Sig: sig}}}
		require.ErrorIs(t, verifyImageEnvelope(env, key.Public(), nil, nil), want, payload)
	}
	require.ErrorIs(t, verifyImageEnvelope(&dsse.Envelope{}, "not a key", nil, nil), ErrUnsupportedKey)
}

func TestVerifyEnvelope_ECDSALegacySHA256(t *testing.T) {
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	for name, curve := range map[string]elliptic.Curve{"P-384": elliptic.P384(), "P-521": elliptic.P521()} {
		t.Run(name, func(t *testing.T) {
			key, err := ecdsa.GenerateKey(curve, rand.Reader)
			require.NoError(t, err)
			sig, err := ecdsa.SignASN1(rand.Reader, key, sha256Sum(dsse.PAE(dsse.PayloadTypeInToto, payload)))
			require.NoError(t, err)
			env := &dsse.Envelope{PayloadType: dsse.PayloadTypeInToto, Payload: payload, Signatures: []dsse.Signature{{Sig: sig}}}
			require.NoError(t, verifyImageEnvelope(env, key.Public(), nil, nil), "a SHA-256 signature made before the per-curve digest still verifies")

			env.Payload = []byte(`{}`)
			require.ErrorIs(t, verifyImageEnvelope(env, key.Public(), nil, nil), ErrSignatureInvalid)
		})
	}
}

func TestVerifyEnvelope_P224SHA256(t *testing.T) {
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	sig, err := ecdsa.SignASN1(rand.Reader, key, sha256Sum(dsse.PAE(dsse.PayloadTypeInToto, payload)))
	require.NoError(t, err)
	env := &dsse.Envelope{PayloadType: dsse.PayloadTypeInToto, Payload: payload, Signatures: []dsse.Signature{{Sig: sig}}}
	require.NoError(t, verifyImageEnvelope(env, key.Public(), nil, nil), "a P-224 envelope signed with SHA-256 still verifies")

	env.Payload = []byte(`{}`)
	require.ErrorIs(t, verifyImageEnvelope(env, key.Public(), nil, nil), ErrSignatureInvalid)
}

func TestNewStatement(t *testing.T) {
	statement, err := newStatement("gcr.io/image", testSHA256, PredicateTypeCosign, json.RawMessage(`{"Data":""}`))
	require.NoError(t, err)
	assert.Equal(t, dsse.StatementTypeV1, statement.Type)
	assert.Equal(t, []dsse.Subject{{Name: "gcr.io/image", Digest: map[string]string{"sha256": strings.Repeat("ab", 32)}}}, statement.Subject)
	assert.Equal(t, PredicateTypeCosign, statement.PredicateType)
	assert.True(t, namesDigest(statement, testSHA256))

	data, err := json.Marshal(statement)
	require.NoError(t, err)
	parsed, err := dsse.ParseStatement(data)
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
	statement, err := dsse.ParseStatement([]byte(`{
		"_type": "https://in-toto.io/Statement/v0.1",
		"subject": [{"name": "gcr.io/image", "digest": {"sha256": "`+strings.Repeat("ab", 32)+`"}}],
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {}
	}`), statementTypeV01)
	require.NoError(t, err)
	assert.Equal(t, "https://slsa.dev/provenance/v0.2", statement.PredicateType)
	assert.True(t, namesDigest(statement, testSHA256))
}

func TestStatement_Names(t *testing.T) {
	statement := &dsse.Statement{Subject: []dsse.Subject{
		{Name: "a", Digest: map[string]string{"sha512": strings.Repeat("cd", 64)}},
		{Name: "b", Digest: map[string]string{"sha256": strings.Repeat("ab", 32)}},
	}}
	assert.True(t, namesDigest(statement, testSHA256))
	assert.True(t, namesDigest(statement, testSHA512))
	assert.False(t, namesDigest(statement, "sha256:"+strings.Repeat("ef", 32)))
	assert.False(t, namesDigest(statement, "sha256:abc"))
}
