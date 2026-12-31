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

package dsse

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/quantum"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	nameES256   = cryptoagility.Name(types.SigECDSAWithSHA256)
	nameES384   = cryptoagility.Name(types.SigECDSAWithSHA384)
	nameES512   = cryptoagility.Name(types.SigECDSAWithSHA512)
	nameEd25519 = cryptoagility.Name(types.SigEd25519)
	nameRS256   = cryptoagility.Name(types.SigSHA256WithRSA)
	nameRS384   = cryptoagility.Name(types.SigSHA384WithRSA)
	nameRS512   = cryptoagility.Name(types.SigSHA512WithRSA)
	namePS256   = cryptoagility.Name(types.SigSHA256WithRSAPSS)
	namePS384   = cryptoagility.Name(types.SigSHA384WithRSAPSS)
	namePS512   = cryptoagility.Name(types.SigSHA512WithRSAPSS)

	// statementTypeV01 is the older statement type cosign writes.
	statementTypeV01 = "https://in-toto.io/Statement/v0.1"
)

// errTestSigner is the error failingSigner signs with.
var errTestSigner = errors.New("test: signer refused")

// testRSAKey is generated once: RSA key generation is slow under -race.
var testRSAKey = sync.OnceValues(func() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 2048)
})

func newRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := testRSAKey()
	require.NoError(t, err)
	return key
}

func newECDSAKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	require.NoError(t, err)
	return key
}

func newEd25519Key(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return key
}

func newMLDSAKey(t *testing.T, params mldsa.Parameters) *mldsa.PrivateKey {
	t.Helper()
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	return key
}

// failingSigner is a crypto.Signer whose key refuses to sign.
type failingSigner struct{ public crypto.PublicKey }

func (s failingSigner) Public() crypto.PublicKey { return s.public }

func (s failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errTestSigner
}

// countingSigner counts the signatures its key makes.
type countingSigner struct {
	crypto.Signer
	uses int
}

func (c *countingSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.uses++
	return c.Signer.Sign(random, digest, opts)
}

// fixedSigner is an RSA handle whose backend signs PKCS#1 v1.5 with one
// hash only, and says so.
type fixedSigner struct {
	countingSigner
	hash crypto.Hash // zero for a backend that fixes RSA-PSS
}

func (s *fixedSigner) SignsPKCS1v15() bool { return s.hash != 0 }

func (s *fixedSigner) SignsPKCS1v15With(hash crypto.Hash) bool { return s.hash == hash }

// fixedPSSSigner is an RSA handle whose backend signs RSA-PSS with one hash
// only, and says so.
type fixedPSSSigner struct{ fixedSigner }

func (s *fixedPSSSigner) SignsPKCS1v15() bool { return false }

func (s *fixedPSSSigner) SignsPKCS1v15With(crypto.Hash) bool { return false }

func (s *fixedPSSSigner) SignsPSSWith(hash crypto.Hash) bool { return s.hash == hash }

// pssSigner signs RSA-PSS whatever it is asked for, and does not say so.
type pssSigner struct{ *rsa.PrivateKey }

func (s pssSigner) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return rsa.SignPSS(random, s.PrivateKey, opts.HashFunc(), digest, nil)
}

// signWith signs payload with key as name does, whatever payload names:
// what another implementation, or an attacker, may write.
func signWith(t *testing.T, key crypto.Signer, name cryptoagility.Name, payload []byte) *Envelope {
	t.Helper()
	alg, ok := algorithms[name]
	require.True(t, ok, name)
	sig, err := key.Sign(rand.Reader, alg.digest(PAE(PayloadTypeInToto, payload)), alg.signerOpts())
	require.NoError(t, err)
	return &Envelope{PayloadType: PayloadTypeInToto, Payload: payload, Signatures: []Signature{{Sig: sig}}}
}

// naming returns a payload that names the algorithm name.
func naming(name cryptoagility.Name) []byte {
	return []byte(`{"signatureAlgorithm":"` + string(name) + `"}`)
}

// verify verifies env as a signed document with no policy; unnamed are the
// algorithms of a payload without the member.
func verify(env *Envelope, publicKey crypto.PublicKey, unnamed ...cryptoagility.Name) error {
	_, err := Verify(env, publicKey, VerifyOptions{Use: cryptoagility.UseSignedDocument, Unnamed: unnamed})
	return err
}

func signOptions(name cryptoagility.Name) SignOptions {
	return SignOptions{Algorithm: name, Use: cryptoagility.UseSignedDocument}
}

// documentPolicy is a policy that limits signed documents to what up says.
func documentPolicy(up cryptoagility.UsePolicy) *cryptoagility.Policy {
	up.Use = cryptoagility.UseSignedDocument
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
}

func testStatement() Statement {
	return Statement{
		Type:          StatementTypeV1,
		Subject:       []Subject{{Name: "image", Digest: map[string]string{"sha256": strings.Repeat("ab", 32)}}},
		PredicateType: "https://example.com/predicate/v1",
		Predicate:     json.RawMessage(`{}`),
	}
}

func TestPAE(t *testing.T) {
	// The DSSE protocol's test vector.
	assert.Equal(t,
		"DSSEv1 29 http://example.com/HelloWorld 11 hello world",
		string(PAE("http://example.com/HelloWorld", []byte("hello world"))))
	assert.Equal(t, "DSSEv1 0  0 ", string(PAE("", nil)))
}

func TestParse_Refuses(t *testing.T) {
	tests := map[string]string{
		"not json":           "{",
		"bad base64 payload": `{"payloadType":"application/vnd.in-toto+json","payload":"!!"}`,
		"wrong payload type": `{"payloadType":"application/json","payload":"e30="}`,
		"no payload type":    `{"payload":"e30="}`,
		"no signatures":      `{"payloadType":"application/vnd.in-toto+json","payload":"e30="}`,
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			env, err := Parse([]byte(data), PayloadTypeInToto)
			require.ErrorIs(t, err, ErrInvalidEnvelope)
			assert.Equal(t, name == "no signatures", errors.Is(err, ErrUnsigned))
			assert.Nil(t, env)
		})
	}
}

func TestParse(t *testing.T) {
	want := signWith(t, newEd25519Key(t), nameEd25519, []byte("{}"))
	data, err := json.Marshal(want)
	require.NoError(t, err)
	got, err := Parse(data, PayloadTypeInToto)
	require.NoError(t, err)
	assert.Equal(t, want, got)
}

func TestParseStatement_Refuses(t *testing.T) {
	subject := `"subject":[{"name":"image","digest":{"sha256":"` + strings.Repeat("ab", 32) + `"}}]`
	tests := map[string]string{
		"not json":                     "[",
		"unknown type":                 `{"_type":"https://in-toto.io/Statement/v2",` + subject + `,"predicateType":"p"}`,
		"older type, not the caller's": `{"_type":"https://in-toto.io/Statement/v0.2",` + subject + `,"predicateType":"p"}`,
		"no type":                      `{` + subject + `,"predicateType":"p"}`,
		"no subject":                   `{"_type":"https://in-toto.io/Statement/v1","subject":[],"predicateType":"p"}`,
		"no predicate type":            `{"_type":"https://in-toto.io/Statement/v1",` + subject + `}`,
	}
	for name, data := range tests {
		t.Run(name, func(t *testing.T) {
			statement, err := ParseStatement([]byte(data), statementTypeV01)
			require.ErrorIs(t, err, ErrInvalidStatement)
			assert.Nil(t, statement)
		})
	}
}

func TestParseStatement_OlderType(t *testing.T) {
	// Older cosign releases write in-toto v0.1 statements.
	payload := []byte(`{
		"_type": "https://in-toto.io/Statement/v0.1",
		"subject": [{"name": "gcr.io/image", "digest": {"sha256": "` + strings.Repeat("ab", 32) + `"}}],
		"predicateType": "https://slsa.dev/provenance/v0.2",
		"predicate": {}
	}`)
	statement, err := ParseStatement(payload, statementTypeV01)
	require.NoError(t, err)
	assert.Equal(t, "https://slsa.dev/provenance/v0.2", statement.PredicateType)
	assert.Empty(t, statement.SignatureAlgorithm)

	statement, err = ParseStatement(payload)
	require.ErrorIs(t, err, ErrInvalidStatement, "an older type is accepted only when the caller names it")
	assert.Nil(t, statement)
}

// TestSigner_SignStatement signs and verifies with every algorithm.
func TestSigner_SignStatement(t *testing.T) {
	p256, p384, p521 := newECDSAKey(t, elliptic.P256()), newECDSAKey(t, elliptic.P384()), newECDSAKey(t, elliptic.P521())
	keys := map[cryptoagility.Name]crypto.Signer{
		nameES256: p256, nameES384: p384, nameES512: p521, nameEd25519: newEd25519Key(t),
		nameMLDSA65: newMLDSAKey(t, mldsa.MLDSA65()),
		nameRS256:   newRSAKey(t), nameRS384: newRSAKey(t), nameRS512: newRSAKey(t),
		namePS256: newRSAKey(t), namePS384: newRSAKey(t), namePS512: newRSAKey(t),
	}
	require.Len(t, keys, len(algorithms), "every algorithm is tested")
	for name, key := range keys {
		t.Run(string(name), func(t *testing.T) {
			signer, err := NewSigner(key, signOptions(name))
			require.NoError(t, err)
			statement := testStatement()
			env, err := signer.SignStatement(statement)
			require.NoError(t, err)
			assert.Empty(t, statement.SignatureAlgorithm, "the caller's statement is not changed")
			assert.Equal(t, PayloadTypeInToto, env.PayloadType)
			require.Len(t, env.Signatures, 1)
			require.NoError(t, verify(env, key.Public()))

			parsed, err := ParseStatement(env.Payload)
			require.NoError(t, err)
			assert.Equal(t, name, parsed.SignatureAlgorithm)
			assert.Equal(t, statement.Subject, parsed.Subject)

			retyped := *env
			retyped.PayloadType = "application/json"
			require.ErrorIs(t, verify(&retyped, key.Public()), ErrSignatureInvalid, "the payload type is signed")
		})
	}
}

func TestNewSigner_Refuses(t *testing.T) {
	// An ECDH key agreement key: no signature algorithm accepts it.
	exchange, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	p256, rsaKey := newECDSAKey(t, elliptic.P256()), newRSAKey(t)
	fixedPSS := &fixedSigner{countingSigner: countingSigner{Signer: rsaKey}}
	fixedSHA512 := &fixedSigner{countingSigner: countingSigner{Signer: rsaKey}, hash: crypto.SHA512}
	fixedPSS512 := &fixedPSSSigner{fixedSigner{countingSigner: countingSigner{Signer: rsaKey}, hash: crypto.SHA512}}

	tests := map[string]struct {
		handle crypto.Signer
		opts   SignOptions
		want   error
	}{
		"no signer":            {nil, signOptions(nameES256), ErrUnsupportedKey},
		"key agreement key":    {failingSigner{public: exchange.PublicKey()}, signOptions(nameES256), ErrUnsupportedKey},
		"unknown curve":        {failingSigner{public: &ecdsa.PublicKey{}}, signOptions(nameES256), ErrUnsupportedKey},
		"no algorithm":         {p256, signOptions(""), ErrAlgorithm},
		"unknown algorithm":    {p256, signOptions("ML-DSA-60"), ErrAlgorithm},
		"hybrid pair":          {p256, signOptions("ML-DSA-65+ECDSA-SHA256"), ErrAlgorithm},
		"another key type":     {p256, signOptions(nameRS256), ErrAlgorithm},
		"backend fixes PSS":    {fixedPSS, signOptions(nameRS256), ErrAlgorithm},
		"backend fixes a hash": {fixedSHA512, signOptions(nameRS256), ErrAlgorithm},
		"backend fixes PKCS1":  {fixedSHA512, signOptions(namePS512), ErrAlgorithm},
		"backend's PSS hash":   {fixedPSS512, signOptions(namePS256), ErrAlgorithm},
		"PSS hash, PKCS1":      {fixedPSS512, signOptions(nameRS512), ErrAlgorithm},
		"no use":               {p256, SignOptions{Algorithm: nameES256}, cryptoagility.ErrNoAllowedAlgorithm},
		"outside the operator policy": {p256, SignOptions{Algorithm: nameES256, Use: cryptoagility.UseSignedDocument,
			Operator: documentPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{nameES384}})}, cryptoagility.ErrNoAllowedAlgorithm},
		"outside the tenant policy": {p256, SignOptions{Algorithm: nameES256, Use: cryptoagility.UseSignedDocument,
			Tenant: documentPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{nameES384}})}, cryptoagility.ErrNoAllowedAlgorithm},
		"invalid policy": {p256, SignOptions{Algorithm: nameES256, Use: cryptoagility.UseSignedDocument,
			Operator: documentPolicy(cryptoagility.UsePolicy{MinStrength: -1})}, cryptoagility.ErrInvalidPolicy},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			signer, err := NewSigner(tt.handle, tt.opts)
			require.ErrorIs(t, err, tt.want)
			assert.Nil(t, signer)
		})
	}
	assert.Zero(t, fixedPSS.uses+fixedSHA512.uses+fixedPSS512.uses, "a refused handle does not sign")

	for name, handle := range map[cryptoagility.Name]crypto.Signer{nameRS512: fixedSHA512, namePS512: fixedPSS512} {
		signer, err := NewSigner(handle, signOptions(name))
		require.NoError(t, err, "the hash the backend fixes is the algorithm's")
		env, err := signer.SignStatement(testStatement())
		require.NoError(t, err)
		require.NoError(t, verify(env, rsaKey.Public()))
	}
}

// TestMalformedKey checks that signing and verification refuse a public key
// that is nil, of a wrong length or not a point, and do not panic on it.
func TestNewSigner_RefusesNilOfAType(t *testing.T) {
	tests := map[string]struct {
		handle crypto.Signer
		name   cryptoagility.Name
	}{
		"ECDSA":          {(*ecdsa.PrivateKey)(nil), nameES256},
		"RSA":            {(*rsa.PrivateKey)(nil), nameRS256},
		"Ed25519":        {ed25519.PrivateKey(nil), nameEd25519},
		"ML-DSA":         {(*mldsa.PrivateKey)(nil), nameMLDSA65},
		"backend ML-DSA": {(*quantum.MLDSAPrivateKey)(nil), nameMLDSA65},
		"backend handle": {(*fixedSigner)(nil), nameRS256},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			var signer *Signer
			var err error
			require.NotPanics(t, func() { signer, err = NewSigner(tt.handle, signOptions(tt.name)) })
			require.ErrorIs(t, err, ErrUnsupportedKey)
			assert.Nil(t, signer)
		})
	}
}

func TestMalformedKey(t *testing.T) {
	offCurve := ecdsa.PublicKey(ecdsaPoint{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)})
	onlyX := ecdsa.PublicKey(ecdsaPoint{Curve: elliptic.P256(), X: big.NewInt(1)})
	onlyY := ecdsa.PublicKey(ecdsaPoint{Curve: elliptic.P256(), Y: big.NewInt(1)})
	noCurve := newECDSAKey(t, elliptic.P256()).PublicKey
	noCurve.Curve = nil
	ed := newEd25519Key(t).Public().(ed25519.PublicKey)
	mldsaKey := newMLDSAKey(t, mldsa.MLDSA65()).PublicKey().Bytes()

	tests := map[string]struct {
		public crypto.PublicKey
		name   cryptoagility.Name
	}{
		"nil":                    {nil, nameES256},
		"nil ECDSA key":          {(*ecdsa.PublicKey)(nil), nameES256},
		"ECDSA key, no point":    {&ecdsa.PublicKey{Curve: elliptic.P256()}, nameES256},
		"ECDSA key, off curve":   {&offCurve, nameES256},
		"ECDSA key, only X":      {&onlyX, nameES256},
		"ECDSA key, only Y":      {&onlyY, nameES256},
		"ECDSA key, no curve":    {&noCurve, nameES256},
		"ECDSA key, empty":       {&ecdsa.PublicKey{}, nameES256},
		"nil RSA key":            {(*rsa.PublicKey)(nil), nameRS256},
		"RSA key, no modulus":    {&rsa.PublicKey{E: 65537}, nameRS256},
		"RSA key, zero modulus":  {&rsa.PublicKey{N: new(big.Int), E: 65537}, nameRS256},
		"RSA key, no exponent":   {&rsa.PublicKey{N: newRSAKey(t).N}, nameRS256},
		"RSA key, even modulus":  {&rsa.PublicKey{N: new(big.Int).Lsh(newRSAKey(t).N, 1), E: 65537}, nameRS256},
		"RSA key, exponent 2":    {&rsa.PublicKey{N: newRSAKey(t).N, E: 2}, nameRS256},
		"RSA key, even exponent": {&rsa.PublicKey{N: newRSAKey(t).N, E: 65536}, nameRS256},
		"nil Ed25519 key":        {ed25519.PublicKey(nil), nameEd25519},
		"Ed25519 key, too short": {ed[:len(ed)-1], nameEd25519},
		"Ed25519 key, too long":  {append(slices.Clone(ed), 0), nameEd25519},
		"nil ML-DSA key":         {(*mldsa.PublicKey)(nil), nameMLDSA65},
		"zero ML-DSA key":        {&mldsa.PublicKey{}, nameMLDSA65},
		"nil backend key":        {(*quantum.MLDSAPublicKey)(nil), nameMLDSA65},
		"backend key, no bytes":  {&quantum.MLDSAPublicKey{Algorithm: string(nameMLDSA65)}, nameMLDSA65},
		"backend key, too short": {&quantum.MLDSAPublicKey{Algorithm: string(nameMLDSA65), Key: mldsaKey[:len(mldsaKey)-1]}, nameMLDSA65},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			// A policy with a minimum makes the policy check read the key.
			policy := documentPolicy(cryptoagility.UsePolicy{MinRSAModulus: 2048})

			opts := signOptions(tt.name)
			opts.Operator = policy
			signer, err := NewSigner(failingSigner{public: tt.public}, opts)
			require.ErrorIs(t, err, ErrUnsupportedKey)
			assert.Nil(t, signer)

			for _, payload := range [][]byte{naming(tt.name), []byte("{}")} {
				env := &Envelope{PayloadType: PayloadTypeInToto, Payload: payload, Signatures: []Signature{{Sig: []byte("signature")}}}
				_, err = Verify(env, tt.public, VerifyOptions{Use: cryptoagility.UseSignedDocument, Operator: policy, Unnamed: []cryptoagility.Name{tt.name}})
				require.ErrorIs(t, err, ErrUnsupportedKey)
			}
		})
	}
}

// newMLDSAHandle returns the signing handle of a new key of the quantum
// backend, whose public key is a *quantum.MLDSAPublicKey.
func newMLDSAHandle(t *testing.T, algorithm types.QuantumAlgorithm) crypto.Signer {
	t.Helper()
	store, err := storage.NewMemoryBackend()
	require.NoError(t, err)
	backend, err := quantum.New(store)
	require.NoError(t, err)
	t.Cleanup(func() { _ = backend.Close() })
	attrs := &types.KeyAttributes{
		CN:                "dsse",
		KeyType:           types.KeyTypeSigning,
		StoreType:         types.StoreQuantum,
		QuantumAttributes: &types.QuantumAttributes{Algorithm: algorithm},
	}
	_, err = backend.GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	handle, err := backend.Signer(context.Background(), attrs)
	require.NoError(t, err)
	return handle
}

// TestSignVerify_MLDSA65 signs with a real backend's key and verifies under
// both forms of its public key. The policies judge the name and the key.
func TestSignVerify_MLDSA65(t *testing.T) {
	handle := newMLDSAHandle(t, types.QuantumAlgorithmMLDSA65)
	backendKey := handle.Public().(*quantum.MLDSAPublicKey)
	standard, err := backendKey.MLDSA()
	require.NoError(t, err)

	allows := documentPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{nameMLDSA65}})
	opts := signOptions(nameMLDSA65)
	opts.Operator, opts.Tenant = allows, allows
	signer, err := NewSigner(handle, opts)
	require.NoError(t, err)
	env, err := signer.SignStatement(testStatement())
	require.NoError(t, err)
	parsed, err := ParseStatement(env.Payload)
	require.NoError(t, err)
	assert.Equal(t, nameMLDSA65, parsed.SignatureAlgorithm)
	require.NoError(t, mldsa.Verify(standard, PAE(env.PayloadType, env.Payload), env.Signatures[0].Sig, nil),
		"the key signs the message itself, with no context")

	refuses := documentPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{nameES256}})
	stronger := documentPolicy(cryptoagility.UsePolicy{MinStrength: 256})
	otherSet := newMLDSAHandle(t, types.QuantumAlgorithmMLDSA87)
	otherStandard, err := otherSet.Public().(*quantum.MLDSAPublicKey).MLDSA()
	require.NoError(t, err)
	for form, public := range map[string]crypto.PublicKey{"backend key": backendKey, "standard key": standard} {
		t.Run(form, func(t *testing.T) {
			_, err := Verify(env, public, VerifyOptions{Use: cryptoagility.UseSignedDocument, Operator: allows, Tenant: allows})
			require.NoError(t, err)

			tampered := *env
			tampered.PayloadType = "application/json"
			require.ErrorIs(t, verify(&tampered, public), ErrSignatureInvalid)

			for _, policy := range []*cryptoagility.Policy{refuses, stronger} {
				_, err = Verify(env, public, VerifyOptions{Use: cryptoagility.UseSignedDocument, Operator: policy})
				require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
				opts := signOptions(nameMLDSA65)
				opts.Tenant = policy
				_, err = NewSigner(failingSigner{public: public}, opts)
				require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			}
		})
	}

	// A key of another parameter set has another name.
	for _, public := range []crypto.PublicKey{otherSet.Public(), otherStandard} {
		require.ErrorIs(t, verify(env, public), ErrAlgorithm)
		_, err = NewSigner(failingSigner{public: public}, signOptions(nameMLDSA65))
		require.ErrorIs(t, err, ErrAlgorithm)
		_, err = NewSigner(failingSigner{public: public}, signOptions("ML-DSA-87"))
		require.ErrorIs(t, err, ErrAlgorithm)
	}
}

func TestSigner_Sign_Refuses(t *testing.T) {
	key := &countingSigner{Signer: newECDSAKey(t, elliptic.P384())}
	signer, err := NewSigner(key, signOptions(nameES384))
	require.NoError(t, err)
	for name, payload := range map[string][]byte{
		"no member":         []byte("{}"),
		"not json":          []byte("not json"),
		"another algorithm": naming(nameES256),
	} {
		t.Run(name, func(t *testing.T) {
			env, err := signer.Sign(PayloadTypeInToto, payload)
			require.ErrorIs(t, err, ErrAlgorithm)
			assert.Nil(t, env)
		})
	}
	statement := testStatement()
	statement.Predicate = json.RawMessage("{")
	env, err := signer.SignStatement(statement)
	require.ErrorIs(t, err, ErrInvalidStatement)
	assert.Nil(t, env)
	assert.Zero(t, key.uses, "a refused payload does not use the key")

	failing, err := NewSigner(failingSigner{public: key.Public()}, signOptions(nameES384))
	require.NoError(t, err)
	env, err = failing.Sign(PayloadTypeInToto, naming(nameES384))
	require.ErrorIs(t, err, ErrSigningFailed)
	require.ErrorIs(t, err, errTestSigner)
	assert.Nil(t, env)

	silent, err := NewSigner(pssSigner{newRSAKey(t)}, signOptions(nameRS256))
	require.NoError(t, err)
	env, err = silent.Sign(PayloadTypeInToto, naming(nameRS256))
	require.ErrorIs(t, err, ErrSigningFailed, "a signature of another padding is not returned")
	assert.Nil(t, env)
}

// TestVerify_Unnamed pins the older rule: an envelope whose payload has no
// member is verified with the algorithms the caller names, and refused when
// it names none.
func TestVerify_Unnamed(t *testing.T) {
	payload := []byte(`{"_type":"https://in-toto.io/Statement/v1"}`)
	keys := map[cryptoagility.Name]crypto.Signer{
		nameES256: newECDSAKey(t, elliptic.P256()), nameRS256: newRSAKey(t), nameEd25519: newEd25519Key(t),
	}
	for name, key := range keys {
		t.Run(string(name), func(t *testing.T) {
			env := signWith(t, key, name, payload)
			require.NoError(t, verify(env, key.Public(), name))

			err := verify(env, key.Public())
			require.ErrorIs(t, err, ErrSignatureInvalid)
			require.ErrorIs(t, err, ErrAlgorithm, "no older rule is the package's default")

			tampered := *env
			tampered.Payload = []byte(`{"_type":"tampered"}`)
			require.ErrorIs(t, verify(&tampered, key.Public(), name), ErrSignatureInvalid)

			retyped := *env
			retyped.PayloadType = "application/json"
			require.ErrorIs(t, verify(&retyped, key.Public(), name), ErrSignatureInvalid,
				"the payload type is signed")
		})
	}
}

// TestVerify_UnnamedTriesEachThatFits checks that an algorithm for a key of
// another type does not end the search for a payload that names none.
func TestVerify_UnnamedTriesEachThatFits(t *testing.T) {
	keys := map[cryptoagility.Name]crypto.Signer{
		nameES256: newECDSAKey(t, elliptic.P256()), nameRS256: newRSAKey(t),
		nameEd25519: newEd25519Key(t), nameMLDSA65: newMLDSAKey(t, mldsa.MLDSA65()),
	}
	every := []cryptoagility.Name{nameES384, namePS256, nameES256, nameRS256, nameEd25519, nameMLDSA65}
	for name, key := range keys {
		t.Run(string(name), func(t *testing.T) {
			env := signWith(t, key, name, []byte("{}"))
			require.NoError(t, verify(env, key.Public(), every...))

			others := slices.DeleteFunc(slices.Clone(every), func(other cryptoagility.Name) bool {
				return algorithms[other].key == algorithms[name].key
			})
			err := verify(env, key.Public(), others...)
			require.ErrorIs(t, err, ErrSignatureInvalid)
			require.ErrorIs(t, err, ErrAlgorithm, "none fits the key")

			err = verify(env, key.Public(), name, "ML-DSA-60")
			require.ErrorIs(t, err, ErrAlgorithm, "an unknown name is the caller's mistake")

			_, err = Verify(env, key.Public(), VerifyOptions{Use: cryptoagility.UseSignedDocument, Unnamed: append(others, name),
				Operator: documentPolicy(cryptoagility.UsePolicy{Allowed: others[:1]})})
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "the one that fits is outside the policy")

			err = verify(signWith(t, key, name, naming(others[0])), key.Public(), every...)
			require.ErrorIs(t, err, ErrAlgorithm, "a name the payload gives is not passed over")
		})
	}
}

// TestVerify_RepeatedCandidateIsHashedOnce counts the digests Verify makes. It
// is not parallel: it replaces the process's SHA-384 while it runs.
func TestVerify_RepeatedCandidateIsHashedOnce(t *testing.T) {
	key := newRSAKey(t)
	env := signWith(t, key, nameRS384, []byte("{}"))
	wrong := Signature{Sig: []byte("signature")}
	env.Signatures = []Signature{wrong, wrong, env.Signatures[0]}

	digests := 0
	crypto.RegisterHash(crypto.SHA384, func() hash.Hash {
		digests++
		return sha512.New384()
	})
	t.Cleanup(func() { crypto.RegisterHash(crypto.SHA384, sha512.New384) })

	require.NoError(t, verify(env, key.Public(), nameRS384, nameRS384, nameES384, nameRS384))
	assert.Equal(t, 1, digests, "one digest for one algorithm")

	err := verify(env, key.Public(), nameES384, nameES384)
	require.ErrorIs(t, err, ErrSignatureInvalid)
	require.ErrorIs(t, err, ErrAlgorithm, "a repeated name that does not fit the key is still a misfit")
	assert.Equal(t, 1, digests, "nothing is hashed for a key no name fits")
}

func TestVerify_Errors(t *testing.T) {
	key := newECDSAKey(t, elliptic.P256())
	env := signWith(t, key, nameES256, []byte("{}"))

	require.ErrorIs(t, verify(env, newECDSAKey(t, elliptic.P256()).Public(), nameES256), ErrSignatureInvalid, "wrong key")
	require.ErrorIs(t, verify(env, newRSAKey(t).Public(), nameRS256), ErrSignatureInvalid, "wrong key type")
	require.ErrorIs(t, verify(env, "not a key", nameES256), ErrUnsupportedKey)

	unsigned := *env
	unsigned.Signatures = nil
	require.ErrorIs(t, verify(&unsigned, key.Public(), nameES256), ErrInvalidEnvelope)
	require.ErrorIs(t, verify(nil, key.Public(), nameES256), ErrInvalidEnvelope)
}

func TestVerify_AnySignature(t *testing.T) {
	key := newEd25519Key(t)
	env := signWith(t, key, nameEd25519, []byte("{}"))

	env.Signatures = append([]Signature{{KeyID: "other", Sig: []byte("garbage")}}, env.Signatures...)
	require.NoError(t, verify(env, key.Public(), nameEd25519), "one valid signature suffices")

	env.Signatures = env.Signatures[:1]
	require.ErrorIs(t, verify(env, key.Public(), nameEd25519), ErrSignatureInvalid)
}

// TestVerify_RefusesNameThatDoesNotFitKey pins that a name is never
// replaced by one the key suggests.
func TestVerify_RefusesNameThatDoesNotFitKey(t *testing.T) {
	key := newECDSAKey(t, elliptic.P256())
	for _, name := range []cryptoagility.Name{nameRS256, nameEd25519, nameMLDSA65, "ML-DSA-87", "ML-DSA-65+ECDSA-SHA256", "ecdsa-sha256", "none"} {
		t.Run(string(name), func(t *testing.T) {
			err := verify(signWith(t, key, nameES256, naming(name)), key.Public(), nameES256)
			require.ErrorIs(t, err, ErrSignatureInvalid)
			require.ErrorIs(t, err, ErrAlgorithm)
		})
	}
}

// TestVerify_RefusesSignatureOfAnotherAlgorithm pins that a payload that
// names its algorithm is verified with that one only, never with the
// algorithms of a payload that names none.
func TestVerify_RefusesSignatureOfAnotherAlgorithm(t *testing.T) {
	p384, rsaKey := newECDSAKey(t, elliptic.P384()), newRSAKey(t)
	tests := map[string]struct {
		key           crypto.Signer
		named, signed cryptoagility.Name
	}{
		"ECDSA digest": {p384, nameES384, nameES256},
		"RSA digest":   {rsaKey, nameRS512, nameRS256},
		"RSA padding":  {rsaKey, nameRS256, namePS256},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			env := signWith(t, tt.key, tt.signed, naming(tt.named))
			require.ErrorIs(t, verify(env, tt.key.Public(), tt.signed, tt.named), ErrSignatureInvalid)

			env = signWith(t, tt.key, tt.named, naming(tt.named))
			require.NoError(t, verify(env, tt.key.Public()), "the named algorithm verifies")
		})
	}
}

// TestVerify_RefusesUnclearMember pins that a member that is no single name
// is refused, and never read as a payload without the member.
func TestVerify_RefusesUnclearMember(t *testing.T) {
	key := newECDSAKey(t, elliptic.P256())
	for name, payload := range map[string]string{
		"empty":           `{"signatureAlgorithm":""}`,
		"null":            `{"signatureAlgorithm":null}`,
		"number":          `{"signatureAlgorithm":1}`,
		"list":            `{"signatureAlgorithm":["ECDSA-SHA256"]}`,
		"repeated":        `{"signatureAlgorithm":"ECDSA-SHA256","signatureAlgorithm":"ECDSA-SHA256"}`,
		"another case":    `{"SignatureAlgorithm":"ECDSA-SHA256"}`,
		"both cases":      `{"signatureAlgorithm":"ECDSA-SHA256","signaturealgorithm":"ECDSA-SHA384"}`,
		"broken after it": `{"signatureAlgorithm":"ECDSA-SHA256","a":`,
		"more than one":   `{"signatureAlgorithm":"ECDSA-SHA256"}{}`,
	} {
		t.Run(name, func(t *testing.T) {
			err := verify(signWith(t, key, nameES256, []byte(payload)), key.Public(), nameES256)
			require.ErrorIs(t, err, ErrSignatureInvalid)
			require.ErrorIs(t, err, ErrAlgorithm)
		})
	}

	nested := []byte(`{"predicate":{"signatureAlgorithm":"ECDSA-SHA384"},"a":["signatureAlgorithm"]}`)
	require.NoError(t, verify(signWith(t, key, nameES256, nested), key.Public(), nameES256), "only a top-level member names the algorithm")
}

func TestVerify_RefusesAlgorithmOutsidePolicy(t *testing.T) {
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	key := newECDSAKey(t, elliptic.P256())
	env := signWith(t, key, nameES256, naming(nameES256))
	allows := func(names ...cryptoagility.Name) *cryptoagility.Policy {
		return documentPolicy(cryptoagility.UsePolicy{Allowed: names})
	}
	retires := func(until time.Time) *cryptoagility.Policy {
		return documentPolicy(cryptoagility.UsePolicy{
			Allowed: []cryptoagility.Name{nameES384},
			Retired: []cryptoagility.Retirement{{Name: nameES256, VerifyUntil: until}},
		})
	}
	tests := map[string]struct {
		operator, tenant *cryptoagility.Policy
		want             error
	}{
		"allowed":                      {allows(nameES256), allows(nameES256, nameES384), nil},
		"outside the operator policy":  {allows(nameES384), nil, cryptoagility.ErrNoAllowedAlgorithm},
		"outside the tenant policy":    {allows(nameES256), allows(nameES384), cryptoagility.ErrNoAllowedAlgorithm},
		"retired, in its grace period": {retires(future), nil, nil},
		"retired, after it":            {nil, retires(past), cryptoagility.ErrAlgorithmRetired},
		"invalid policy":               {documentPolicy(cryptoagility.UsePolicy{MinStrength: -1}), nil, cryptoagility.ErrInvalidPolicy},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			opts := VerifyOptions{Use: cryptoagility.UseSignedDocument, Operator: tt.operator, Tenant: tt.tenant, Unnamed: []cryptoagility.Name{nameES384}}
			_, err := Verify(env, key.Public(), opts)
			if tt.want == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.want)
			require.NotErrorIs(t, err, ErrSignatureInvalid, "the refusal comes before any verification")
		})
	}

	rsaKey := newRSAKey(t)
	_, err := Verify(signWith(t, rsaKey, nameRS256, naming(nameRS256)), rsaKey.Public(), VerifyOptions{
		Use:      cryptoagility.UseSignedDocument,
		Operator: documentPolicy(cryptoagility.UsePolicy{MinRSAModulus: 3072}),
	})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "the minimums judge the key")

	_, err = Verify(env, key.Public(), VerifyOptions{})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm, "a use is required")
}

// TestVerify_RSADigestFollowsAlgorithm checks each RSA algorithm's signature
// with crypto/rsa, over the digest its name says.
func TestVerify_RSADigestFollowsAlgorithm(t *testing.T) {
	key := newRSAKey(t)
	for name, hash := range map[cryptoagility.Name]crypto.Hash{
		nameRS256: crypto.SHA256, nameRS384: crypto.SHA384, nameRS512: crypto.SHA512,
		namePS256: crypto.SHA256, namePS384: crypto.SHA384, namePS512: crypto.SHA512,
	} {
		t.Run(string(name), func(t *testing.T) {
			signer, err := NewSigner(key, signOptions(name))
			require.NoError(t, err)
			env, err := signer.SignStatement(testStatement())
			require.NoError(t, err)

			h := hash.New()
			h.Write(PAE(env.PayloadType, env.Payload))
			if algorithms[name].pss {
				require.NoError(t, rsa.VerifyPSS(&key.PublicKey, hash, h.Sum(nil), env.Signatures[0].Sig, nil))
			} else {
				require.NoError(t, rsa.VerifyPKCS1v15(&key.PublicKey, hash, h.Sum(nil), env.Signatures[0].Sig))
			}
			require.NoError(t, verify(env, key.Public()))
		})
	}
}

// TestVerify_KeyIDNamesKeyAndVersion checks that the caller's key id is
// written and that Verify returns the one of the signature that verified.
func TestVerify_KeyIDNamesKeyAndVersion(t *testing.T) {
	const keyID = "release:7"
	key := newECDSAKey(t, elliptic.P256())
	opts := signOptions(nameES256)
	opts.KeyID = keyID
	signer, err := NewSigner(key, opts)
	require.NoError(t, err)
	env, err := signer.SignStatement(testStatement())
	require.NoError(t, err)
	require.Len(t, env.Signatures, 1)
	assert.Equal(t, keyID, env.Signatures[0].KeyID)

	env.Signatures = append([]Signature{{KeyID: "release:6", Sig: []byte("garbage")}}, env.Signatures...)
	signature, err := Verify(env, key.Public(), VerifyOptions{Use: cryptoagility.UseSignedDocument})
	require.NoError(t, err)
	assert.Equal(t, keyID, signature.KeyID)
	assert.Equal(t, env.Signatures[1].Sig, signature.Sig)
}
