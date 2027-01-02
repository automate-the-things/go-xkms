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

package oidc

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmsjwt "github.com/jeremyhahn/go-xkms/pkg/encoding/jwt"
)

// fakeSigner is a DPoPSigner whose private key stays in an unexported field,
// as a TPM or phone key would. It records every input given to SignMessage
// and fails the test if Sign is called.
type fakeSigner struct {
	t    *testing.T
	priv *ecdsa.PrivateKey
	pub  crypto.PublicKey // returned by Public; defaults to priv's public half
	raw  bool             // return raw r||s instead of ASN.1 DER

	// signFn, when set, replaces the default signature.
	signFn func(msg []byte) ([]byte, error)

	mu   sync.Mutex
	msgs [][]byte
	opts []crypto.SignerOpts
}

func newFakeSigner(t *testing.T, raw bool) *fakeSigner {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return &fakeSigner{t: t, priv: priv, raw: raw}
}

func (f *fakeSigner) Public() crypto.PublicKey {
	if f.pub != nil {
		return f.pub
	}
	return &f.priv.PublicKey
}

func (f *fakeSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	f.t.Errorf("Sign was called; a DPoP signer must only receive SignMessage")
	return nil, errors.New("fakeSigner: Sign is not supported")
}

func (f *fakeSigner) SignMessage(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	f.mu.Lock()
	f.msgs = append(f.msgs, append([]byte(nil), msg...))
	f.opts = append(f.opts, opts)
	f.mu.Unlock()

	if f.signFn != nil {
		return f.signFn(msg)
	}
	if f.raw {
		return jwt.SigningMethodES256.Sign(string(msg), f.priv)
	}
	digest := sha256.Sum256(msg)
	return ecdsa.SignASN1(rand.Reader, f.priv, digest[:])
}

func (f *fakeSigner) calls() ([][]byte, []crypto.SignerOpts) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([][]byte(nil), f.msgs...), append([]crypto.SignerOpts(nil), f.opts...)
}

// verifyDPoPProof checks proof with golang-jwt under the key carried in its
// own jwk header and returns the parsed token.
func verifyDPoPProof(t *testing.T, proof string) *jwt.Token {
	t.Helper()
	token, err := jwt.Parse(proof, func(tok *jwt.Token) (interface{}, error) {
		jwk, ok := tok.Header["jwk"].(map[string]interface{})
		if !ok {
			return nil, errors.New("no jwk header")
		}
		x, err := base64.RawURLEncoding.DecodeString(jwk["x"].(string))
		if err != nil {
			return nil, err
		}
		y, err := base64.RawURLEncoding.DecodeString(jwk["y"].(string))
		if err != nil {
			return nil, err
		}
		raw := append(append([]byte{0x04}, x...), y...)
		return ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	}, jwt.WithValidMethods([]string{"ES256"}))
	require.NoError(t, err, "DPoP proof must verify under its own jwk")
	require.True(t, token.Valid)
	return token
}

// dpopPrivateKey returns the private key that SerializePrivateKey writes for a
// generated or deserialized key.
func dpopPrivateKey(t *testing.T, key *DPoPKey) *ecdsa.PrivateKey {
	t.Helper()
	pemData, err := key.SerializePrivateKey()
	require.NoError(t, err)
	block, rest := pem.Decode([]byte(pemData))
	require.NotNil(t, block)
	require.Empty(t, rest)
	require.Equal(t, "EC PRIVATE KEY", block.Type)
	priv, err := x509.ParseECPrivateKey(block.Bytes)
	require.NoError(t, err)
	return priv
}

// recordingSigner passes SignMessage on to a key's own signer and records the
// messages.
type recordingSigner struct {
	DPoPSigner
	msgs  []string
	spoil bool // change the signature before it is returned
}

func (r *recordingSigner) SignMessage(random io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.msgs = append(r.msgs, string(msg))
	if r.spoil {
		msg = append([]byte("x"), msg...)
	}
	return r.DPoPSigner.SignMessage(random, msg, opts)
}

// requireSignsThroughSigner proves that key makes its proofs with its signer
// alone and verifies each signature before it returns the proof.
func requireSignsThroughSigner(t *testing.T, key *DPoPKey) {
	t.Helper()
	require.IsType(t, &softwareDPoPSigner{}, key.signer)
	rec := &recordingSigner{DPoPSigner: key.signer}
	key.signer = rec

	proof, err := key.GenerateProof(testProofOptions())
	require.NoError(t, err)
	token := verifyDPoPProof(t, proof)
	assert.Equal(t, "dpop+jwt", token.Header["typ"])
	assert.Equal(t, []string{proof[:strings.LastIndex(proof, ".")]}, rec.msgs)

	rec.spoil = true
	proof, err = key.GenerateProof(testProofOptions())
	require.ErrorIs(t, err, xkmsjwt.ErrECDSASignatureUnverified)
	assert.Empty(t, proof)
}

func TestDPoPKey_GeneratedKeySignsThroughSigner(t *testing.T) {
	key, err := GenerateDPoPKey()
	require.NoError(t, err)
	requireSignsThroughSigner(t, key)
}

func TestDPoPKey_DeserializedKeySignsThroughSigner(t *testing.T) {
	generated, err := GenerateDPoPKey()
	require.NoError(t, err)
	pemData, err := generated.SerializePrivateKey()
	require.NoError(t, err)

	key, err := DeserializeDPoPKey(pemData)
	require.NoError(t, err)
	assert.Equal(t, generated.PublicJWK(), key.PublicJWK())
	again, err := key.SerializePrivateKey()
	require.NoError(t, err)
	assert.Equal(t, pemData, again, "the PEM form must not change")
	requireSignsThroughSigner(t, key)

	x, y := dpopCoordinates(generated.public)
	d, err := dpopPrivateKey(t, generated).Bytes()
	require.NoError(t, err)
	fromJWK, err := DPoPKeyFromCoordinates(x, y, d)
	require.NoError(t, err)
	requireSignsThroughSigner(t, fromJWK)
}

func testProofOptions() *DPoPProofOptions {
	return &DPoPProofOptions{HTTPMethod: "POST", HTTPUri: "https://idp.example/token"}
}

func TestNewDPoPKeyFromSigner_ProofVerifies(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  bool
	}{{"der", false}, {"raw", true}} {
		t.Run(tc.name, func(t *testing.T) {
			signer := newFakeSigner(t, tc.raw)
			key, err := NewDPoPKeyFromSigner(signer)
			require.NoError(t, err)
			assert.Same(t, signer, key.signer, "the key must sign through the signer it was given")

			proof, err := key.GenerateProof(testProofOptions())
			require.NoError(t, err)

			token := verifyDPoPProof(t, proof)
			assert.Equal(t, "dpop+jwt", token.Header["typ"])
			assert.Equal(t, "ES256", token.Header["alg"])

			parts := strings.Split(proof, ".")
			require.Len(t, parts, 3)
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			require.NoError(t, err)
			assert.Len(t, sig, 64, "ES256 signature must be raw r||s")
		})
	}
}

func TestNewDPoPKeyFromSigner_SignerReceivesUndigestedInput(t *testing.T) {
	signer := newFakeSigner(t, false)
	key, err := NewDPoPKeyFromSigner(signer)
	require.NoError(t, err)

	var proofs []string
	for range 2 {
		proof, err := key.GenerateProof(testProofOptions())
		require.NoError(t, err)
		proofs = append(proofs, proof)
	}

	msgs, opts := signer.calls()
	require.Len(t, msgs, len(proofs), "one SignMessage call per proof")
	for i, proof := range proofs {
		signingInput := proof[:strings.LastIndex(proof, ".")]
		assert.Equal(t, signingInput, string(msgs[i]), "signer must receive header.payload, not a digest")
		assert.Equal(t, crypto.SHA256, opts[i])
	}
}

func TestNewDPoPKeyFromSigner_RejectsNilSigner(t *testing.T) {
	key, err := NewDPoPKeyFromSigner(nil)
	assert.Nil(t, key)
	var invalid *ErrInvalidDPoPKey
	require.ErrorAs(t, err, &invalid)
}

func TestNewDPoPKeyFromSigner_RejectsNonP256(t *testing.T) {
	ecKey := func(c elliptic.Curve) crypto.PublicKey {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		require.NoError(t, err)
		return &k.PublicKey
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	cases := map[string]crypto.PublicKey{
		"P-224":     ecKey(elliptic.P224()),
		"P-384":     ecKey(elliptic.P384()),
		"P-521":     ecKey(elliptic.P521()),
		"RSA":       &rsaKey.PublicKey,
		"Ed25519":   edPub,
		"nil ecdsa": (*ecdsa.PublicKey)(nil),
		"nil curve": &ecdsa.PublicKey{},
		"off-curve": &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, //nolint:staticcheck // an off-curve point can only be built from raw coordinates.
	}
	for name, pub := range cases {
		t.Run(name, func(t *testing.T) {
			signer := newFakeSigner(t, false)
			signer.pub = pub
			key, err := NewDPoPKeyFromSigner(signer)
			assert.Nil(t, key)
			var invalid *ErrInvalidDPoPKey
			require.ErrorAs(t, err, &invalid)
		})
	}
}

func TestDPoPKey_Signer_ErrorIsWrapped(t *testing.T) {
	errHardware := errors.New("hardware refused")
	signer := newFakeSigner(t, false)
	signer.signFn = func([]byte) ([]byte, error) { return nil, errHardware }
	key, err := NewDPoPKeyFromSigner(signer)
	require.NoError(t, err)

	proof, err := key.GenerateProof(testProofOptions())
	require.ErrorIs(t, err, errHardware)
	assert.Empty(t, proof)
}

func TestDPoPKey_Signer_RejectsBadSignature(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	cases := map[string]func(s *fakeSigner) func([]byte) ([]byte, error){
		"other key": func(*fakeSigner) func([]byte) ([]byte, error) {
			return func(msg []byte) ([]byte, error) {
				d := sha256.Sum256(msg)
				return ecdsa.SignASN1(rand.Reader, other, d[:])
			}
		},
		"hash of digest": func(s *fakeSigner) func([]byte) ([]byte, error) {
			return func(msg []byte) ([]byte, error) {
				d := sha256.Sum256(msg)
				dd := sha256.Sum256(d[:])
				return ecdsa.SignASN1(rand.Reader, s.priv, dd[:])
			}
		},
		"empty": func(*fakeSigner) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { return []byte{}, nil }
		},
		"malformed": func(*fakeSigner) func([]byte) ([]byte, error) {
			return func([]byte) ([]byte, error) { return []byte{0x30, 0x03, 0x02, 0x01}, nil }
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			signer := newFakeSigner(t, false)
			signer.signFn = mk(signer)
			key, err := NewDPoPKeyFromSigner(signer)
			require.NoError(t, err)

			proof, err := key.GenerateProof(testProofOptions())
			require.ErrorIs(t, err, xkmsjwt.ErrECDSASignatureUnverified)
			assert.Empty(t, proof)
		})
	}
}

func TestDPoPKey_Signer_SerializeRefused(t *testing.T) {
	key, err := NewDPoPKeyFromSigner(newFakeSigner(t, false))
	require.NoError(t, err)

	pemData, err := key.SerializePrivateKey()
	require.ErrorIs(t, err, ErrDPoPKeyNotExportable)
	assert.Empty(t, pemData)
}

func TestDPoPKey_Signer_PublicJWK(t *testing.T) {
	signer := newFakeSigner(t, false)
	pub := &ecdsa.PublicKey{}
	*pub = signer.priv.PublicKey
	signer.pub = pub

	key, err := NewDPoPKeyFromSigner(signer)
	require.NoError(t, err)

	software, err := newSoftwareDPoPKey(signer.priv)
	require.NoError(t, err)
	want := software.PublicJWK()
	require.NotNil(t, want)
	assert.Equal(t, want, key.PublicJWK())

	// The caller changes its own copy: the key's jwk must not follow.
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	*pub = other.PublicKey
	assert.Equal(t, want, key.PublicJWK())

	proof, err := key.GenerateProof(testProofOptions())
	require.NoError(t, err)
	verifyDPoPProof(t, proof)
}

func TestTokenResponse_SetDPoPKey_SignerRefused(t *testing.T) {
	key, err := NewDPoPKeyFromSigner(newFakeSigner(t, false))
	require.NoError(t, err)

	soft, err := GenerateDPoPKey()
	require.NoError(t, err)
	tr := &TokenResponse{}
	require.NoError(t, tr.SetDPoPKey(soft))
	before := tr.DPoPKeyPEM
	require.NotEmpty(t, before)

	err = tr.SetDPoPKey(key)
	require.ErrorIs(t, err, ErrDPoPKeyNotExportable)
	assert.Equal(t, before, tr.DPoPKeyPEM, "a PEM already set must be left unchanged")
}
