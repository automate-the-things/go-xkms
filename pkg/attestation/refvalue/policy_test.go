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

package refvalue

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/veraison/go-cose"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// countingSigner counts the signatures its key makes.
type countingSigner struct {
	crypto.Signer
	uses int
}

func (c *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	c.uses++
	return c.Signer.Sign(r, digest, opts)
}

// documentPolicy is a policy that limits reference values to what up says.
func documentPolicy(up cryptoagility.UsePolicy) *cryptoagility.Policy {
	up.Use = cryptoagility.UseReferenceValue
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{up}}
}

const (
	sha256Name = cryptoagility.Name(types.SigECDSAWithSHA256)
	sha384Name = cryptoagility.Name(types.SigECDSAWithSHA384)
)

var (
	only384  = documentPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{sha384Name}})
	only256  = documentPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{sha256Name}})
	otherUse = &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseLUKS2KDF, Allowed: []cryptoagility.Name{"argon2id"}}}}
	// A limit on signed documents says nothing about reference values.
	signedDocuments384 = &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseSignedDocument, Allowed: []cryptoagility.Name{sha384Name}}}}
	unreadable         = &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseLUKS2KDF, MinStrength: -1}}}
)

func rsaSigner(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("rsa key: %v", err)
	}
	return key
}

func TestSign_CryptoPolicy(t *testing.T) {
	unsigned := buildUnsigned(t, buildCoMID(t), nil)
	retired256 := documentPolicy(cryptoagility.UsePolicy{Retired: []cryptoagility.Retirement{{Name: sha256Name, VerifyUntil: time.Now().Add(time.Hour)}}})
	strong := documentPolicy(cryptoagility.UsePolicy{MinStrength: 128})
	modulus := documentPolicy(cryptoagility.UsePolicy{MinRSAModulus: 3072})
	p256 := newKey(t, elliptic.P256())
	rsa2048, rsa3072 := rsaSigner(t, 2048), rsaSigner(t, 3072)

	cases := []struct {
		name     string
		key      crypto.Signer
		alg      cose.Algorithm
		policies []*cryptoagility.Policy
		want     error
	}{
		{"no policy", p256, cose.AlgorithmES256, nil, nil},
		{"nil policies", p256, cose.AlgorithmES256, []*cryptoagility.Policy{nil, nil}, nil},
		{"policy of another use", p256, cose.AlgorithmES256, []*cryptoagility.Policy{otherUse}, nil},
		{"policy of signed documents", p256, cose.AlgorithmES256, []*cryptoagility.Policy{signedDocuments384}, nil},
		{"allowed", p256, cose.AlgorithmES256, []*cryptoagility.Policy{only256}, nil},
		{"outside the operator policy", p256, cose.AlgorithmES256, []*cryptoagility.Policy{only384, nil}, cryptoagility.ErrNoAllowedAlgorithm},
		{"outside the tenant policy", p256, cose.AlgorithmES256, []*cryptoagility.Policy{only256, only384}, cryptoagility.ErrNoAllowedAlgorithm},
		{"retired, in its grace period", p256, cose.AlgorithmES256, []*cryptoagility.Policy{retired256}, cryptoagility.ErrNoAllowedAlgorithm},
		{"unreadable operator policy", p256, cose.AlgorithmES256, []*cryptoagility.Policy{unreadable}, cryptoagility.ErrInvalidPolicy},
		{"unreadable tenant policy", p256, cose.AlgorithmES256, []*cryptoagility.Policy{nil, unreadable}, cryptoagility.ErrInvalidPolicy},
		{"RSA key below the minimum strength", rsa2048, cose.AlgorithmPS256, []*cryptoagility.Policy{strong}, cryptoagility.ErrNoAllowedAlgorithm},
		{"RSA key at the minimum strength", rsa3072, cose.AlgorithmPS256, []*cryptoagility.Policy{strong}, nil},
		{"RSA key below the minimum modulus", rsa2048, cose.AlgorithmPS256, []*cryptoagility.Policy{modulus}, cryptoagility.ErrNoAllowedAlgorithm},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			signer := &countingSigner{Signer: tc.key}
			signed, err := Sign(context.Background(), unsigned, signer, tc.alg, testSignerName, tc.policies...)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Sign: got %v, want %v", err, tc.want)
			}
			if tc.want != nil {
				if signer.uses != 0 || signed != nil {
					t.Fatalf("a refused Sign used the key %d times and returned %d bytes", signer.uses, len(signed))
				}
				return
			}
			if _, err := VerifySigned(signed, VerifyOptions{PublicKey: tc.key.Public()}); err != nil {
				t.Fatalf("VerifySigned: %v", err)
			}
		})
	}
}

func TestVerifySigned_CryptoPolicy(t *testing.T) {
	now := time.Now()
	unsigned := buildUnsigned(t, buildCoMID(t), nil)
	sign := func(key crypto.Signer, alg cose.Algorithm) []byte {
		t.Helper()
		signed, err := Sign(context.Background(), unsigned, key, alg, testSignerName)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		return signed
	}
	retired := func(until time.Time) *cryptoagility.Policy {
		return documentPolicy(cryptoagility.UsePolicy{
			Allowed: []cryptoagility.Name{sha384Name},
			Retired: []cryptoagility.Retirement{{Name: sha256Name, VerifyUntil: until}},
		})
	}
	grace, over := retired(now.Add(time.Hour)), retired(now.Add(-time.Hour))
	p256, rsa2048 := newKey(t, elliptic.P256()), rsaSigner(t, 2048)
	es256, ps256 := sign(p256, cose.AlgorithmES256), sign(rsa2048, cose.AlgorithmPS256)
	forged := newKey(t, elliptic.P256())

	cases := []struct {
		name             string
		signed           []byte
		key              crypto.PublicKey
		operator, tenant *cryptoagility.Policy
		want             error
	}{
		{"no policy", es256, p256.Public(), nil, nil, nil},
		{"policy of another use", es256, p256.Public(), otherUse, nil, nil},
		{"allowed", es256, p256.Public(), only256, only256, nil},
		{"outside the operator policy", es256, p256.Public(), only384, nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"outside the tenant policy", es256, p256.Public(), nil, only384, cryptoagility.ErrNoAllowedAlgorithm},
		{"retired, in its grace period", es256, p256.Public(), grace, nil, nil},
		{"retired, after its grace period", es256, p256.Public(), over, nil, cryptoagility.ErrAlgorithmRetired},
		{"retired with no date", es256, p256.Public(), nil, retired(time.Time{}), cryptoagility.ErrAlgorithmRetired},
		{"operator grace, tenant excludes", es256, p256.Public(), grace, only384, cryptoagility.ErrNoAllowedAlgorithm},
		{"unreadable operator policy", es256, p256.Public(), unreadable, nil, cryptoagility.ErrInvalidPolicy},
		{"unreadable tenant policy", es256, p256.Public(), nil, unreadable, cryptoagility.ErrInvalidPolicy},
		{"RSA key below the minimum modulus", ps256, rsa2048.Public(), documentPolicy(cryptoagility.UsePolicy{MinRSAModulus: 3072}), nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"refused before the signature is checked", es256, forged.Public(), only384, nil, cryptoagility.ErrNoAllowedAlgorithm},
		{"a permitted name still needs its signature", es256, forged.Public(), grace, nil, ErrSignature},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := VerifySigned(tc.signed, VerifyOptions{PublicKey: tc.key, Now: now, OperatorPolicy: tc.operator, TenantPolicy: tc.tenant})
			if !errors.Is(err, tc.want) {
				t.Fatalf("VerifySigned: got %v, want %v", err, tc.want)
			}
			if tc.want == nil {
				checkManifest(t, m)
			}
		})
	}
}
