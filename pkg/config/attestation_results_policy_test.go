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

package config

import (
	"crypto"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// countingSigner counts the signatures its key makes.
type countingSigner struct {
	crypto.Signer
	signed int
}

func (s *countingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.signed++
	return s.Signer.Sign(r, digest, opts)
}

// resultPolicy is a policy whose signed documents hold rule.
func resultPolicy(rule cryptoagility.UsePolicy) *cryptoagility.Policy {
	rule.Use = cryptoagility.UseSignedDocument
	return &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{rule}}
}

// The crypto policy judges the configured signature algorithm before the
// result key signs anything, NewIssuer's probe included.
func TestResultIssuer_CryptoPolicy(t *testing.T) {
	es256 := cryptoagility.Name(types.SigECDSAWithSHA256)
	es384 := cryptoagility.Name(types.SigECDSAWithSHA384)
	allows := resultPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{es256}})
	refuses := resultPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{es384}})
	cases := map[string]struct {
		policies []*cryptoagility.Policy
		want     error
	}{
		"no policy":          {},
		"nil policies":       {policies: []*cryptoagility.Policy{nil, nil}},
		"use not listed":     {policies: []*cryptoagility.Policy{{Uses: []cryptoagility.UsePolicy{{Use: cryptoagility.UseLUKS2KDF, Allowed: []cryptoagility.Name{"pbkdf2"}}}}}},
		"allowed":            {policies: []*cryptoagility.Policy{allows, allows}},
		"operator refuses":   {policies: []*cryptoagility.Policy{refuses, nil}, want: cryptoagility.ErrNoAllowedAlgorithm},
		"tenant refuses":     {policies: []*cryptoagility.Policy{allows, refuses}, want: cryptoagility.ErrNoAllowedAlgorithm},
		"key under strength": {policies: []*cryptoagility.Policy{resultPolicy(cryptoagility.UsePolicy{MinStrength: 192})}, want: cryptoagility.ErrNoAllowedAlgorithm},
		"retired, in grace": {policies: []*cryptoagility.Policy{resultPolicy(cryptoagility.UsePolicy{
			Retired: []cryptoagility.Retirement{{Name: es256, VerifyUntil: time.Now().Add(time.Hour)}},
		})}, want: cryptoagility.ErrNoAllowedAlgorithm},
		"unreadable": {policies: []*cryptoagility.Policy{nil, {Uses: []cryptoagility.UsePolicy{
			{Use: cryptoagility.UseLUKS2KDF, MinStrength: -1},
		}}}, want: cryptoagility.ErrInvalidPolicy},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			signer := &countingSigner{Signer: p256Key(t)}
			store := &keyStore{keyID: "k", signer: signer}
			a := &AttestationConfig{Results: &AttestationResultsConfig{
				Issuer: "v", KeyID: "k", SignatureAlgorithm: string(es256),
			}}
			iss, err := a.ResultIssuer(store.resolve, c.policies...)
			if c.want == nil {
				if err != nil || iss == nil {
					t.Fatalf("ResultIssuer() = %v, %v", iss, err)
				}
				return
			}
			if !errors.Is(err, c.want) || !errors.Is(err, ErrAttestationResults) || iss != nil {
				t.Fatalf("ResultIssuer() = %v, %v; want %v", iss, err, c.want)
			}
			if signer.signed != 0 {
				t.Fatalf("the key signed %d times under a refused algorithm", signer.signed)
			}
		})
	}
}

// Without the section there is no algorithm to judge, so no policy stops
// the Verifier starting.
func TestResultIssuer_CryptoPolicyAbsentSection(t *testing.T) {
	refuses := resultPolicy(cryptoagility.UsePolicy{Allowed: []cryptoagility.Name{"Ed25519"}})
	iss, err := (&AttestationConfig{}).ResultIssuer(nil, refuses)
	if err != nil || iss != nil {
		t.Fatalf("ResultIssuer() = %v, %v; want none", iss, err)
	}
}
