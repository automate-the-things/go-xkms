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

package phone

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// heldKeyBackend returns a backend whose phone holds one key, in hardware: it
// calls the key's algorithm algorithm and sends der as its public key.
func heldKeyBackend(t *testing.T, algorithm string, der []byte) *Backend {
	t.Helper()
	return newTestBackend(t, SenderFunc(func(_ context.Context, req *pairingproto.Request) (*pairingproto.Response, error) {
		switch req.Method {
		case pairingproto.MethodLocalGetKeyInfo:
			return mockSuccessResponse(pairingproto.LocalGetKeyInfoResult{KeyInfo: pairingproto.KeyInfo{
				KeyID: "held", Algorithm: algorithm, SecurityLevel: pairingproto.SecurityLevelTEE,
			}}), nil
		case pairingproto.MethodLocalGetPublicKey:
			return mockSuccessResponse(pairingproto.LocalGetPublicKeyResult{PublicKey: der, Format: "der", Algorithm: algorithm}), nil
		default:
			return nil, errors.New("unexpected method " + req.Method)
		}
	}))
}

// keyMethods are the methods that resolve a key of the phone and hand
// something out for it.
var keyMethods = map[string]func(*Backend, *types.KeyAttributes) error{
	"GetKey": func(b *Backend, attrs *types.KeyAttributes) error {
		_, err := b.GetKey(context.Background(), attrs)
		return err
	},
	"Signer": func(b *Backend, attrs *types.KeyAttributes) error {
		_, err := b.Signer(context.Background(), attrs)
		return err
	},
	"Decrypter": func(b *Backend, attrs *types.KeyAttributes) error {
		_, err := b.Decrypter(context.Background(), attrs)
		return err
	},
	"ExportPublicKey": func(b *Backend, attrs *types.KeyAttributes) error {
		_, err := b.ExportPublicKey(context.Background(), attrs, "der")
		return err
	},
}

// TestBackend_NamedFamily: a key is handed out for its own family and for a
// lookup by name alone, and for no other family.
func TestBackend_NamedFamily(t *testing.T) {
	spki := func(pub any) []byte {
		t.Helper()
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatalf("MarshalPKIXPublicKey: %v", err)
		}
		return der
	}
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_, mldsaDER := mldsaTestKey(t, mldsa.MLDSA65())

	named := map[x509.PublicKeyAlgorithm]*types.KeyAttributes{
		x509.ECDSA:   {CN: "held", KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}},
		x509.RSA:     {CN: "held", KeyAlgorithm: x509.RSA},
		x509.Ed25519: {CN: "held", KeyAlgorithm: x509.Ed25519},
		x509.MLDSA:   mldsaAttrs("held", types.QuantumAlgorithmMLDSA65),
	}
	for _, held := range []struct {
		algorithm string
		family    x509.PublicKeyAlgorithm
		der       []byte
	}{
		{"ES256", x509.ECDSA, spki(&ecKey.PublicKey)},
		{"RS256", x509.RSA, spki(&rsaKey.PublicKey)},
		{"EdDSA", x509.Ed25519, spki(edPub)},
		{pairingproto.AlgorithmMLDSA65, x509.MLDSA, mldsaDER},
	} {
		b := heldKeyBackend(t, held.algorithm, held.der)
		for method, call := range keyMethods {
			t.Run(held.algorithm+"/"+method, func(t *testing.T) {
				if err := call(b, &types.KeyAttributes{CN: "held"}); err != nil {
					t.Errorf("by name alone: %v", err)
				}
				for family, attrs := range named {
					err := call(b, attrs)
					if family == held.family && err != nil {
						t.Errorf("named %s: %v", family, err)
					}
					if family != held.family && !errors.Is(err, ErrInvalidResponse) {
						t.Errorf("named %s: err = %v, want ErrInvalidResponse", family, err)
					}
				}
				symmetric := &types.KeyAttributes{CN: "held", SymmetricAlgorithm: types.SymmetricAES256GCM}
				if err := call(b, symmetric); !errors.Is(err, ErrInvalidResponse) {
					t.Errorf("named %s: err = %v, want ErrInvalidResponse", types.SymmetricAES256GCM, err)
				}
			})
		}
	}

	// The public key decides for an algorithm name this backend does not know.
	b := heldKeyBackend(t, "RSA-OAEP", spki(&rsaKey.PublicKey))
	for _, method := range []string{"GetKey", "Signer", "Decrypter"} {
		if err := keyMethods[method](b, named[x509.RSA]); err != nil {
			t.Errorf("%s of an RSA-OAEP key named RSA: %v", method, err)
		}
		if err := keyMethods[method](b, named[x509.ECDSA]); !errors.Is(err, ErrInvalidResponse) {
			t.Errorf("%s of an RSA-OAEP key named ECDSA: err = %v, want ErrInvalidResponse", method, err)
		}
	}
}

// TestBackend_Symmetric_NamedFamily: an ML-DSA key of the phone is not handed
// out as a symmetric key, and a symmetric key is not handed out as an ML-DSA
// key.
func TestBackend_Symmetric_NamedFamily(t *testing.T) {
	_, der := mldsaTestKey(t, mldsa.MLDSA65())
	symmetric := &types.KeyAttributes{CN: "held", SymmetricAlgorithm: types.SymmetricAES256GCM}
	for method, call := range map[string]func(*Backend, *types.KeyAttributes) error{
		"GetSymmetricKey": func(b *Backend, attrs *types.KeyAttributes) error {
			_, err := b.GetSymmetricKey(context.Background(), attrs)
			return err
		},
		"SymmetricEncrypter": func(b *Backend, attrs *types.KeyAttributes) error {
			_, err := b.SymmetricEncrypter(context.Background(), attrs)
			return err
		},
	} {
		t.Run(method, func(t *testing.T) {
			b := heldKeyBackend(t, pairingproto.AlgorithmMLDSA65, der)
			if err := call(b, symmetric); !errors.Is(err, ErrInvalidResponse) {
				t.Errorf("ML-DSA key named symmetric: err = %v, want ErrInvalidResponse", err)
			}
			for name := range phoneAlgorithmToSymmetric {
				b := heldKeyBackend(t, name, nil)
				if err := call(b, symmetric); err != nil {
					t.Errorf("%s key named symmetric: %v", name, err)
				}
				if err := call(b, mldsaAttrs("held", types.QuantumAlgorithmMLDSA65)); !errors.Is(err, ErrInvalidResponse) {
					t.Errorf("%s key named ML-DSA: err = %v, want ErrInvalidResponse", name, err)
				}
			}
		})
	}
}
