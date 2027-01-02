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

package xkms_test

import (
	"context"
	"crypto/ed25519"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// phoneKeyNames is the one name each phone key signs under.
var phoneKeyNames = map[string]types.SignatureAlgorithmName{
	"ES256": types.SigECDSAWithSHA256, "ES384": types.SigECDSAWithSHA384,
	"RS256": types.SigSHA256WithRSA, "RS512": types.SigSHA512WithRSA,
	"PS256": types.SigSHA256WithRSAPSS, "PS384": types.SigSHA384WithRSAPSS, "PS512": types.SigSHA512WithRSAPSS,
	"EdDSA": types.SigEd25519,
}

// allowSignatures limits key-service signatures to the allowed names.
func allowSignatures(t *testing.T, svc *xkms.XKMSService, allowed ...types.SignatureAlgorithmName) {
	t.Helper()
	store, err := policystore.New(testutil.NewMemoryDAOFactory())
	require.NoError(t, err)
	use := cryptoagility.UsePolicy{Use: cryptoagility.UseKeyServiceSignature}
	for _, name := range allowed {
		use.Allowed = append(use.Allowed, cryptoagility.Name(name))
	}
	_, err = store.PutOperator(context.Background(), 0, &cryptoagility.Policy{Uses: []cryptoagility.UsePolicy{use}})
	require.NoError(t, err)
	svc.SetCryptoPolicyStore(store)
}

// otherPhoneNames is every name of phoneKeyNames but algorithm's.
func otherPhoneNames(algorithm string) []types.SignatureAlgorithmName {
	var names []types.SignatureAlgorithmName
	for other, name := range phoneKeyNames {
		if other != algorithm {
			names = append(names, name)
		}
	}
	return names
}

// TestPhoneKey_OmittedHashIsTheKeys checks that a request that names no hash
// signs with the key's own, with no policy and with one that allows only the
// key's name, that the reply names the hash, and that the signature verifies
// with an omitted hash too, and is invalid for another message.
func TestPhoneKey_OmittedHashIsTheKeys(t *testing.T) {
	message := []byte("a message signed under the key's hash")
	for algorithm, name := range phoneKeyNames {
		for _, governed := range []bool{false, true} {
			t.Run(algorithm+map[bool]string{false: "/no policy", true: "/allowed"}[governed], func(t *testing.T) {
				svc, device := setupPhoneService(t)
				if governed {
					allowSignatures(t, svc, name)
				}
				ctx := context.Background()
				padding := ""
				if isPSS(algorithm) {
					padding = "pss"
				}

				resp, err := svc.Sign(ctx, &transport.SignRequest{Backend: "phone", KeyID: algorithm, Data: message, Padding: padding})
				require.NoError(t, err)
				if algorithm == "EdDSA" {
					assert.Empty(t, resp.Hash)
					assert.True(t, ed25519.Verify(device.keys[algorithm].Public().(ed25519.PublicKey), message, resp.Signature))
				} else {
					assert.Equal(t, phoneKeyAlgorithms[algorithm].String(), resp.Hash)
					verifyPhoneSignature(t, device, algorithm, message, resp.Signature)
				}

				verified, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: "phone", KeyID: algorithm, Data: message, Signature: resp.Signature, Padding: padding})
				require.NoError(t, err)
				assert.True(t, verified.Valid, "the signature does not verify with an omitted hash")

				wrong, err := svc.Verify(ctx, &transport.VerifyRequest{Backend: "phone", KeyID: algorithm, Data: []byte("another message"), Signature: resp.Signature, Padding: padding})
				require.NoError(t, err, "a wrong message is an invalid signature, not a refusal")
				assert.False(t, wrong.Valid, "the signature verifies for another message")
			})
		}
	}
}

// TestPhoneKey_PolicyForbidsItsScheme checks that a policy that allows every
// name but the key's refuses the key, with the policy's error, before
// anything reaches the phone.
func TestPhoneKey_PolicyForbidsItsScheme(t *testing.T) {
	for algorithm := range phoneKeyNames {
		t.Run(algorithm, func(t *testing.T) {
			svc, device := setupPhoneService(t)
			allowSignatures(t, svc, otherPhoneNames(algorithm)...)
			req := &transport.SignRequest{Backend: "phone", KeyID: algorithm, Data: []byte("message")}
			if isPSS(algorithm) {
				req.Padding = "pss"
			}
			_, err := svc.Sign(context.Background(), req)
			require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
			assert.Empty(t, device.signed, "a forbidden key signed")
		})
	}
}

// TestPhoneKey_CreationIsJudgedByItsScheme checks that a policy that forbids
// the one scheme a new phone key would sign with refuses its creation, though
// it allows the key's family another.
func TestPhoneKey_CreationIsJudgedByItsScheme(t *testing.T) {
	svc, _ := setupPhoneService(t)
	allowSignatures(t, svc, types.SigSHA256WithRSA, types.SigSHA512WithRSAPSS)
	_, err := svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{Backend: "phone", KeyID: "new", KeyType: "signing", Algorithm: "rsa", KeySize: 2048, Hash: "SHA-512"})
	require.ErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
	_, err = svc.GenerateKey(context.Background(), &transport.GenerateKeyRequest{Backend: "phone", KeyID: "new", KeyType: "signing", Algorithm: "rsa", KeySize: 2048})
	require.NotErrorIs(t, err, cryptoagility.ErrNoAllowedAlgorithm)
}
