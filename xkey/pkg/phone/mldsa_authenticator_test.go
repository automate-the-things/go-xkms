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

package phone

import (
	"crypto"
	"crypto/mldsa"
	"encoding/json"
	"testing"

	"github.com/fxamacker/cbor/v2"
	"github.com/jeremyhahn/go-xkms/pkg/fido2/authenticator"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// An authenticator on the phone backend accepts each advertised ML-DSA
// algorithm in its config and creates a credential with it.
func TestAuthenticator_PhoneBackend_MLDSACredential(t *testing.T) {
	if !noiseOutsideFIPS(t) {
		return
	}

	for _, tc := range []struct {
		alg    int
		params mldsa.Parameters
	}{
		{pairingproto.COSEAlgMLDSA44, mldsa.MLDSA44()},
		{pairingproto.COSEAlgMLDSA65, mldsa.MLDSA65()},
		{pairingproto.COSEAlgMLDSA87, mldsa.MLDSA87()},
	} {
		backend, responder := setupNoiseSessionPair(t)

		// The mock phone holds a real ML-DSA key of the requested set.
		var phoneKey *mldsa.PrivateKey
		responder.handlers[pairingproto.MethodGenerateKey] = func(raw json.RawMessage) (interface{}, error) {
			var p pairingproto.GenerateKeyParams
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			assert.Equal(t, tc.alg, p.Algorithm)
			priv, err := mldsa.GenerateKey(tc.params)
			if err != nil {
				return nil, err
			}
			phoneKey = priv
			coseKey, err := cbor.Marshal(map[int]interface{}{
				1:  7, // kty AKP
				3:  tc.alg,
				-1: priv.PublicKey().Bytes(),
			})
			if err != nil {
				return nil, err
			}
			return &pairingproto.GenerateKeyResult{PublicKeyCOSE: coseKey}, nil
		}
		responder.handlers[pairingproto.MethodSign] = func(raw json.RawMessage) (interface{}, error) {
			var p pairingproto.SignParams
			if err := json.Unmarshal(raw, &p); err != nil {
				return nil, err
			}
			sig, err := phoneKey.Sign(nil, p.DataHash, crypto.Hash(0))
			if err != nil {
				return nil, err
			}
			return &pairingproto.SignResult{Signature: sig}, nil
		}

		auth, err := authenticator.NewAuthenticator(&authenticator.Config{
			UserPresenceHandler:    authenticator.NewAutoGrantHandler(),
			AAGUID:                 authenticator.DefaultAAGUID,
			SupportedAlgorithms:    []int{tc.alg},
			MaxCredentials:         100,
			MaxResidentCredentials: 25,
			PINMinLength:           4,
			PINMaxRetries:          8,
			AttestationFormat:      authenticator.AttestationFormatNone,
			KeyBackend:             backend,
			Storage:                authenticator.NewMemoryStorage(),
		})
		require.NoError(t, err, "COSE id %d must be a valid authenticator algorithm", tc.alg)

		go responder.handleOne()

		resp, err := auth.MakeCredential(
			make([]byte, authenticator.ClientDataHashSize),
			authenticator.RelyingParty{ID: "example.com", Name: "Example"},
			authenticator.User{ID: []byte("user-mldsa"), Name: "pq@example.com"},
			[]authenticator.PublicKeyCredentialParam{{Type: "public-key", Alg: tc.alg}},
			nil,
		)
		require.NoError(t, err, "COSE id %d", tc.alg)
		require.NotNil(t, resp)
		assert.Equal(t, authenticator.AttestationFormatNone, resp.Fmt)

		// The registration carries the phone's ML-DSA key and algorithm.
		regData, err := authenticator.ParseAuthData(resp.AuthData)
		require.NoError(t, err)
		var coseKey map[int]interface{}
		require.NoError(t, cbor.Unmarshal(regData.PublicKey, &coseKey))
		assert.EqualValues(t, 7, coseKey[1], "kty")
		assert.EqualValues(t, tc.alg, coseKey[3], "alg")
		pubBytes, ok := coseKey[-1].([]byte)
		require.True(t, ok, "COSE key has no public key bytes")
		pub, err := mldsa.NewPublicKey(tc.params, pubBytes)
		require.NoError(t, err)

		// An assertion signs authenticatorData || clientDataHash with that key.
		clientDataHash := make([]byte, authenticator.ClientDataHashSize)
		for i := range clientDataHash {
			clientDataHash[i] = byte(i)
		}
		go responder.handleOne()
		assertion, err := auth.GetAssertion(clientDataHash, "example.com",
			[]authenticator.CredentialDescriptor{{Type: "public-key", ID: regData.CredentialID}}, nil)
		require.NoError(t, err, "COSE id %d", tc.alg)
		signed := append(append([]byte{}, assertion.AuthData...), clientDataHash...)
		require.NoError(t, mldsa.Verify(pub, signed, assertion.Signature, nil), "COSE id %d", tc.alg)

		_ = auth.Close()
		_ = backend.Close()
	}
}
