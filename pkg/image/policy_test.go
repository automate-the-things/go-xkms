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

package image

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

const (
	nameRSA256  = cryptoagility.Name(types.SigSHA256WithRSA)
	nameES256   = cryptoagility.Name(types.SigECDSAWithSHA256)
	nameES384   = cryptoagility.Name(types.SigECDSAWithSHA384)
	nameEd25519 = cryptoagility.Name(types.SigEd25519)
)

// documentPolicy is a policy that limits signed documents to what up says.
func documentPolicy(up cryptoagility.UsePolicy) *cryptoagility.Policy {
	up.Use = cryptoagility.UseSignedDocument
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
}

// onlyNames is a policy whose signed documents use one of names.
func onlyNames(names ...cryptoagility.Name) *cryptoagility.Policy {
	return documentPolicy(cryptoagility.UsePolicy{Allowed: names})
}

// retiredName is a policy that allows allowed and verifies retired until
// until.
func retiredName(allowed, retired cryptoagility.Name, until time.Time) *cryptoagility.Policy {
	return documentPolicy(cryptoagility.UsePolicy{
		Allowed: []cryptoagility.Name{allowed},
		Retired: []cryptoagility.Retirement{{Name: retired, VerifyUntil: until}},
	})
}

// otherUsePolicy limits a use other than signed documents.
func otherUsePolicy() *cryptoagility.Policy {
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseLUKS2KDF, Allowed: []cryptoagility.Name{"argon2id"}}}}
}

// unreadablePolicy is a policy Validate refuses.
func unreadablePolicy() *cryptoagility.Policy {
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseLUKS2KDF, MinStrength: -1}}}
}

// countingKey counts the signatures its key makes.
type countingKey struct {
	crypto.Signer
	uses int
}

func (c *countingKey) Sign(random io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.uses++
	return c.Signer.Sign(random, digest, opts)
}

func newP384Key(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	return key
}

func TestSigner_SignImage_CryptoPolicy(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	p256, p384, rsa2048, ed := newECDSAKey(t), newP384Key(t), newRSAKey(t), newEd25519Key(t)
	cases := []struct {
		name             string
		key              crypto.Signer
		operator, tenant *cryptoagility.Policy
		want             error
	}{
		{"no policy", p256, nil, nil, nil},
		{"policy of another use", p256, otherUsePolicy(), nil, nil},
		{"P-256 allowed", p256, onlyNames(nameES256), onlyNames(nameES256, nameES384), nil},
		{"P-384 allowed", p384, onlyNames(nameES384), nil, nil},
		{"RSA allowed", rsa2048, onlyNames(nameRSA256), nil, nil},
		{"Ed25519 allowed", ed, onlyNames(nameEd25519), nil, nil},
		{"outside the operator policy", p256, onlyNames(nameES384), nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"outside the tenant policy", p256, onlyNames(nameES256), onlyNames(nameES384), cryptoagility.ErrNoAllowedAlgorithm},
		{"P-384 signs SHA-384, not SHA-256", p384, onlyNames(nameES256), nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"retired, in its grace period", p256, retiredName(nameES384, nameES256, soon), nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"RSA key below the minimum modulus", rsa2048, documentPolicy(cryptoagility.UsePolicy{MinRSAModulus: 3072}), nil, cryptoagility.ErrNoAllowedAlgorithm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newSignerFixture(t, registryConfig{referrers: true})
			key := &countingKey{Signer: tc.key}
			signer, err := NewSigner(&SignerConfig{
				Signer:         kms(key),
				Certificate:    f.pki.codeSigning(t, tc.key.Public()),
				Chain:          []*x509.Certificate{f.pki.certificate},
				Registry:       f.client,
				Log:            &tlogRecorder{},
				OperatorPolicy: tc.operator,
				TenantPolicy:   tc.tenant,
			})
			require.NoError(t, err)

			result, err := signer.SignImage(t.Context(), f.ref, nil)
			if tc.want != nil {
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, result)
				require.Zero(t, key.uses, "a refused signature must not use the key")
				_, err = f.verifier(t, VerifierConfig[purpose]{}).VerifyImage(t.Context(), f.ref)
				require.ErrorIs(t, err, ErrNoAttestation, "nothing may be pushed")
				return
			}
			require.NoError(t, err)
			require.Equal(t, 1, key.uses)
			verified, err := f.verifier(t, VerifierConfig[purpose]{OperatorPolicy: tc.operator, TenantPolicy: tc.tenant}).VerifyImage(t.Context(), f.ref)
			require.NoError(t, err)
			require.Equal(t, f.digest, verified.Digest)
		})
	}
}

func TestVerifier_VerifyImage_CryptoPolicy(t *testing.T) {
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	f := newSignerFixture(t, registryConfig{referrers: true})
	f.pushAttestation(t, f.validAttestation(t)) // ECDSA P-256

	cases := []struct {
		name             string
		operator, tenant *cryptoagility.Policy
		want             error
	}{
		{"no policy", nil, nil, nil},
		{"policy of another use", otherUsePolicy(), nil, nil},
		{"allowed", onlyNames(nameES256), onlyNames(nameES256), nil},
		{"outside the operator policy", onlyNames(nameES384), nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"outside the tenant policy", onlyNames(nameES256), onlyNames(nameES384), cryptoagility.ErrNoAllowedAlgorithm},
		{"retired, in its grace period", retiredName(nameES384, nameES256, future), nil, nil},
		{"retired, after its grace period", retiredName(nameES384, nameES256, past), nil, cryptoagility.ErrAlgorithmRetired},
		{"retired by the tenant, after its grace period", nil, retiredName(nameES384, nameES256, past), cryptoagility.ErrAlgorithmRetired},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result, err := f.verifier(t, VerifierConfig[purpose]{OperatorPolicy: tc.operator, TenantPolicy: tc.tenant}).VerifyImage(t.Context(), f.ref)
			if tc.want != nil {
				require.ErrorIs(t, err, ErrNoValidAttestation)
				require.ErrorIs(t, err, tc.want)
				require.Nil(t, result)
				return
			}
			require.NoError(t, err)
			require.Equal(t, f.digest, result.Digest)
		})
	}
}

// TestCryptoPolicy_Unreadable pins that an invalid policy is refused at
// construction and never read as no policy.
func TestCryptoPolicy_Unreadable(t *testing.T) {
	f := newSignerFixture(t, registryConfig{})
	key := newECDSAKey(t)
	for name, pair := range map[string][2]*cryptoagility.Policy{
		"operator": {unreadablePolicy(), nil},
		"tenant":   {nil, unreadablePolicy()},
	} {
		t.Run(name, func(t *testing.T) {
			signer, err := NewSigner(&SignerConfig{
				Signer:         kms(key),
				Certificate:    f.pki.codeSigning(t, key.Public()),
				Registry:       f.client,
				Log:            &tlogRecorder{},
				OperatorPolicy: pair[0],
				TenantPolicy:   pair[1],
			})
			require.ErrorIs(t, err, cryptoagility.ErrInvalidPolicy)
			require.Nil(t, signer)

			verifier, err := NewVerifier(&VerifierConfig[purpose]{
				Registry:       f.client,
				Roots:          f.pki.roots(),
				Purpose:        testPurpose,
				OperatorPolicy: pair[0],
				TenantPolicy:   pair[1],
			})
			require.ErrorIs(t, err, cryptoagility.ErrInvalidPolicy)
			require.Nil(t, verifier)
		})
	}
}

// TestVerifyEnvelope_CryptoPolicyJudgesEachDigest pins that a P-384
// envelope is judged by the digest it was signed over: the curve's SHA-384
// and the SHA-256 of older envelopes are two names.
func TestVerifyEnvelope_CryptoPolicyJudgesEachDigest(t *testing.T) {
	future, past := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)
	key := newP384Key(t)
	current := signUnnamed(t, key, []byte("{}"))
	signature, err := key.Sign(rand.Reader, sha256Sum(dsse.PAE(dsse.PayloadTypeInToto, []byte("{}"))), crypto.SHA256)
	require.NoError(t, err)
	legacy := &dsse.Envelope{PayloadType: dsse.PayloadTypeInToto, Payload: []byte("{}"), Signatures: []dsse.Signature{{Sig: signature}}}

	cases := []struct {
		name   string
		env    *dsse.Envelope
		policy *cryptoagility.Policy
		want   error
	}{
		{"SHA-384 signature, SHA-384 allowed", current, onlyNames(nameES384), nil},
		{"SHA-384 signature, SHA-256 allowed", current, onlyNames(nameES256), ErrSignatureInvalid},
		{"SHA-256 signature, SHA-384 allowed", legacy, onlyNames(nameES384), ErrSignatureInvalid},
		{"SHA-256 signature, SHA-256 allowed", legacy, onlyNames(nameES256), nil},
		{"SHA-256 signature, in its grace period", legacy, retiredName(nameES384, nameES256, future), nil},
		{"SHA-256 signature, after its grace period", legacy, retiredName(nameES384, nameES256, past), ErrSignatureInvalid},
		{"neither allowed", current, onlyNames(nameEd25519), cryptoagility.ErrNoAllowedAlgorithm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.ErrorIs(t, verifyImageEnvelope(tc.env, key.Public(), tc.policy, nil), tc.want)
		})
	}

	// Once a permitted digest was tried, a signature that does not verify is
	// an invalid signature, and the other digest's refusal is only text.
	otherKey := newP384Key(t).Public()
	for policy, refusal := range map[*cryptoagility.Policy]error{
		onlyNames(nameES384):                    cryptoagility.ErrNoAllowedAlgorithm,
		onlyNames(nameES256):                    cryptoagility.ErrNoAllowedAlgorithm,
		retiredName(nameES384, nameES256, past): cryptoagility.ErrAlgorithmRetired,
	} {
		err = verifyImageEnvelope(current, otherKey, policy, nil)
		require.ErrorIs(t, err, ErrSignatureInvalid)
		require.NotErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
		require.NotErrorIs(t, err, cryptoagility.ErrAlgorithmRetired)
		require.ErrorContains(t, err, refusal.Error())
	}

	// With nothing allowed the refusal comes before any verification.
	err = verifyImageEnvelope(current, newP384Key(t).Public(), onlyNames(nameEd25519), nil)
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	require.NotErrorIs(t, err, ErrSignatureInvalid)
}
