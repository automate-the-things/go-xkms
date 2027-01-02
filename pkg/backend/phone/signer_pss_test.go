package phone

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// backendSigner returns the signer Backend.Signer resolves for key, held by a
// mock phone under algorithm, and a count of the local.sign requests sent.
func backendSigner(t *testing.T, key crypto.Signer, algorithm string) (crypto.MessageSigner, *int) {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		t.Fatalf("failed to encode the public key: %v", err)
	}
	signs := new(int)
	b := newTestBackend(t, &mockSender{
		sendFunc: func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
			switch req.Method {
			case pairingproto.MethodLocalGetKeyInfo:
				return mockSuccessResponse(pairingproto.LocalGetKeyInfoResult{KeyInfo: pairingproto.KeyInfo{KeyID: "k", KeyType: "signing", Algorithm: algorithm}}), nil
			case pairingproto.MethodLocalGetPublicKey:
				return mockSuccessResponse(pairingproto.LocalGetPublicKeyResult{PublicKey: der, Format: "der", Algorithm: algorithm}), nil
			case pairingproto.MethodLocalSign:
				*signs++
				raw, err := json.Marshal(req.Params)
				if err != nil {
					return nil, err
				}
				var params pairingproto.LocalSignParams
				if err := json.Unmarshal(raw, &params); err != nil {
					return nil, err
				}
				sig, err := phoneSign(key, algorithm, params.Data)
				if err != nil {
					return nil, err
				}
				return mockSuccessResponse(pairingproto.LocalSignResult{Signature: sig, Algorithm: algorithm}), nil
			}
			return nil, errors.New("unexpected method " + req.Method)
		},
	})
	signer, err := b.Signer(context.Background(), &types.KeyAttributes{CN: "k"})
	if err != nil {
		t.Fatalf("failed to get the signer: %v", err)
	}
	ms, ok := signer.(crypto.MessageSigner)
	if !ok {
		t.Fatalf("the backend's signer is a %T, no crypto.MessageSigner", signer)
	}
	return ms, signs
}

// TestMapKeyInfoToAttributes_CarriesTheRSAScheme checks that a listed RSA key
// names the one hash and padding it signs with, and that a key of another
// family, whose algorithm its curve tells, lists as before.
func TestMapKeyInfoToAttributes_CarriesTheRSAScheme(t *testing.T) {
	want := map[string]x509.SignatureAlgorithm{
		"RS256": x509.SHA256WithRSA, "RS384": x509.SHA384WithRSA, "RS512": x509.SHA512WithRSA,
		"PS256": x509.SHA256WithRSAPSS, "PS384": x509.SHA384WithRSAPSS, "PS512": x509.SHA512WithRSAPSS,
		"ES256": 0, "ES384": 0, "ES512": 0, "EdDSA": 0,
	}
	for algorithm, scheme := range want {
		attrs := mapKeyInfoToAttributes(&pairingproto.KeyInfo{KeyID: "k", KeyType: "signing", Algorithm: algorithm})
		var hash crypto.Hash
		if scheme != 0 {
			hash = phoneAlgorithmHashes[algorithm]
		}
		if attrs.SignatureAlgorithm != scheme || attrs.Hash != hash {
			t.Errorf("%s lists as %v with %v, want %v with %v", algorithm, attrs.SignatureAlgorithm, attrs.Hash, scheme, hash)
		}
	}
}

// TestPhoneSigner_PSSOptionsNeedAPSKey checks that every key that is no PS*
// key refuses PSS options, whatever salt length they name, before anything is
// sent, and still signs with its own options.
func TestPhoneSigner_PSSOptionsNeedAPSKey(t *testing.T) {
	rsaKey := testRSAKey(t)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("failed to generate key: %v", err)
	}
	keys := map[string]crypto.Signer{
		"ES256": testECKey(t, elliptic.P256()), "ES384": testECKey(t, elliptic.P384()), "ES512": testECKey(t, elliptic.P521()),
		"RS256": rsaKey, "RS384": rsaKey, "RS512": rsaKey, "EdDSA": edKey,
	}
	msg := []byte("a message")
	for algorithm, key := range keys {
		h := phoneAlgorithmHashes[algorithm]
		salts := []int{rsa.PSSSaltLengthAuto, rsa.PSSSaltLengthEqualsHash, -2, 1, 20, 32, 48, 64}
		for _, salt := range salts {
			t.Run(fmt.Sprintf("%s/salt %d", algorithm, salt), func(t *testing.T) {
				signer, signs := backendSigner(t, key, algorithm)
				_, err := signer.SignMessage(rand.Reader, msg, &rsa.PSSOptions{Hash: h, SaltLength: salt})
				if !errors.Is(err, backend.ErrInvalidAlgorithm) {
					t.Errorf("SignMessage with PSS options: got %v, want backend.ErrInvalidAlgorithm", err)
				}
				if *signs != 0 {
					t.Error("a refused request reached the phone")
				}
			})
		}
		t.Run(algorithm+"/own options", func(t *testing.T) {
			signer, _ := backendSigner(t, key, algorithm)
			if _, err := signer.SignMessage(rand.Reader, msg, h); err != nil {
				t.Errorf("SignMessage with the key's own hash: %v", err)
			}
		})
	}
}
