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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	nameRSA384 = cryptoagility.Name(types.SigSHA384WithRSA)
	nameRSA512 = cryptoagility.Name(types.SigSHA512WithRSA)
	namePSS256 = cryptoagility.Name(types.SigSHA256WithRSAPSS)
)

// allows returns a policy that permits only names for an image envelope.
func allows(names ...cryptoagility.Name) *cryptoagility.Policy {
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseSignedDocument, Allowed: names}}}
}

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

// fixedPSSKMSSigner is fixedPSSSigner in a KMS, whose salt is as long as the
// digest, as the KMS algorithms fix it.
type fixedPSSKMSSigner struct{ fixedPSSSigner }

func (s *fixedPSSKMSSigner) Sign(r io.Reader, digest []byte, _ crypto.SignerOpts) ([]byte, error) {
	return rsa.SignPSS(r, s.key, crypto.SHA256, digest, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
}

func (s *fixedPSSKMSSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(types.StoreGCPKMS, s)
}

// TestSigner_SignImage_RSAAlgorithm checks that a new RSA signature is one
// the key's backend makes and both policies permit, SHA-256 with PKCS#1 v1.5
// where nothing says another, and that the image then verifies.
func TestSigner_SignImage_RSAAlgorithm(t *testing.T) {
	key := newRSAKey(t)
	fixedSHA512 := &fixedHashSigner{key: key, hash: crypto.SHA512}
	tests := map[string]struct {
		key              crypto.Signer
		operator, tenant *cryptoagility.Policy
		want             cryptoagility.Name // empty when refused
		refusal          error
	}{
		"nothing says another":             {key: kms(key), want: nameRSA256},
		"key fixed to SHA-512":             {key: fixedSHA512, want: nameRSA512},
		"key fixed to RSA-PSS":             {key: &fixedPSSKMSSigner{fixedPSSSigner{key: key}}, want: namePSS256},
		"operator permits only SHA384-RSA": {key: kms(key), operator: allows(nameRSA384), want: nameRSA384},
		"tenant permits only SHA384-RSA":   {key: kms(key), tenant: allows(nameRSA384), want: nameRSA384},
		"both policies, one in common":     {key: kms(key), operator: allows(nameRSA256, nameRSA512), tenant: allows(nameRSA384, nameRSA512), want: nameRSA512},
		"policies with none in common":     {key: kms(key), operator: allows(nameRSA256), tenant: allows(nameRSA384), refusal: cryptoagility.ErrNoAllowedAlgorithm},
		"key fixed outside the policy":     {key: fixedSHA512, operator: allows(nameRSA384), refusal: cryptoagility.ErrNoAllowedAlgorithm},
		"PKCS#1 key, policy permits PSS":   {key: fixedSHA512, operator: allows(namePSS256), refusal: cryptoagility.ErrNoAllowedAlgorithm},
		"policy permits no RSA signature":  {key: kms(key), operator: allows(nameEd25519), refusal: cryptoagility.ErrNoAllowedAlgorithm},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{referrers: true})
			signer, err := NewSigner(&SignerConfig{
				Signer: tt.key, Certificate: f.pki.codeSigning(t, tt.key.Public()), Chain: []*x509.Certificate{f.pki.certificate},
				Registry: f.client, Log: &tlogRecorder{}, OperatorPolicy: tt.operator, TenantPolicy: tt.tenant,
			})
			require.NoError(t, err)
			result, err := signer.SignImage(t.Context(), f.ref, nil)
			if tt.refusal != nil {
				require.ErrorIs(t, err, tt.refusal)
				assert.Nil(t, result)
				return
			}
			require.NoError(t, err)

			env, err := dsse.Parse(result.Envelope, dsse.PayloadTypeInToto)
			require.NoError(t, err)
			statement, err := dsse.ParseStatement(env.Payload)
			require.NoError(t, err)
			assert.Equal(t, tt.want, statement.SignatureAlgorithm)
			_, err = f.verifier(t, VerifierConfig[purpose]{OperatorPolicy: tt.operator, TenantPolicy: tt.tenant}).VerifyImage(t.Context(), f.ref)
			require.NoError(t, err)
		})
	}
}

// TestSigner_SignImage_KeyID checks that the pushed envelope names the key
// and its version by the fingerprint of the public key, that another version
// has another name, and that an envelope without one still verifies.
func TestSigner_SignImage_KeyID(t *testing.T) {
	f := newSignerFixture(t, registryConfig{referrers: true})
	seen := map[string]bool{}
	for name, key := range map[string]crypto.Signer{
		"ECDSA, version 1": newECDSAKey(t), "ECDSA, version 2": newECDSAKey(t),
		"RSA": newRSAKey(t), "Ed25519": newEd25519Key(t),
	} {
		t.Run(name, func(t *testing.T) {
			result, err := f.signer(t, key, nil).SignImage(t.Context(), f.ref, nil)
			require.NoError(t, err)
			env, err := dsse.Parse(result.Envelope, dsse.PayloadTypeInToto)
			require.NoError(t, err)
			require.Len(t, env.Signatures, 1)

			spki, err := x509.MarshalPKIXPublicKey(key.Public())
			require.NoError(t, err)
			keyID := env.Signatures[0].KeyID
			assert.Equal(t, base64.RawURLEncoding.EncodeToString(sha256Sum(spki)), keyID)
			assert.False(t, seen[keyID], "each key and version has a name of its own")
			seen[keyID] = true
			require.NoError(t, verifyImageEnvelope(env, key.Public(), nil, nil))

			env.Signatures[0].KeyID = ""
			require.NoError(t, verifyImageEnvelope(env, key.Public(), nil, nil), "an envelope without a keyid verifies")
		})
	}
}

// TestVerifyImageEnvelope_UnnamedRSAKeepsSHA256 pins the older rule: an RSA
// envelope whose statement names no algorithm is PKCS#1 v1.5 over SHA-256,
// whatever a new signature may be.
func TestVerifyImageEnvelope_UnnamedRSAKeepsSHA256(t *testing.T) {
	key := newRSAKey(t)
	message := dsse.PAE(dsse.PayloadTypeInToto, []byte("{}"))
	unnamed := func(sig []byte, err error) *dsse.Envelope {
		require.NoError(t, err)
		return &dsse.Envelope{PayloadType: dsse.PayloadTypeInToto, Payload: []byte("{}"), Signatures: []dsse.Signature{{Sig: sig}}}
	}
	older := unnamed(rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sha256Sum(message)))
	require.NoError(t, verifyImageEnvelope(older, key.Public(), nil, nil))

	sum := sha512.Sum512(message)
	require.ErrorIs(t, verifyImageEnvelope(unnamed(rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA512, sum[:])), key.Public(), nil, nil), ErrSignatureInvalid)
	require.ErrorIs(t, verifyImageEnvelope(unnamed(rsa.SignPSS(rand.Reader, key, crypto.SHA256, sha256Sum(message), nil)), key.Public(), nil, nil), ErrSignatureInvalid)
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
