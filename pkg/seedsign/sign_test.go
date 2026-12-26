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

package seedsign

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
)

const testDocument = `{"version":1,"tenants":[{"name":"acme"}]}`

var testRef = KeyRef{ID: "seed", Version: 3}

func ecKey(t *testing.T, curve elliptic.Curve) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// signWith signs as a key store does: over the scheme's digest of the PAE.
func signWith(key crypto.Signer) SignFunc {
	return func(_ context.Context, pae []byte, name cryptoagility.Name) ([]byte, error) {
		how := dsseSchemes[name]
		if how.hash == 0 {
			return key.Sign(rand.Reader, pae, crypto.Hash(0))
		}
		h := how.hash.New()
		h.Write(pae)
		var opts crypto.SignerOpts = how.hash
		if how.pss {
			opts = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: how.hash}
		}
		return key.Sign(rand.Reader, h.Sum(nil), opts)
	}
}

func signSeed(t *testing.T, key crypto.Signer, scheme cryptoagility.Name, ref KeyRef) []byte {
	t.Helper()
	envelope, err := Sign(context.Background(), []byte(testDocument), scheme, ref, signWith(key))
	if err != nil {
		t.Fatal(err)
	}
	return envelope
}

func newVerifier(t *testing.T, key crypto.PublicKey, schemes ...cryptoagility.Name) *Verifier {
	t.Helper()
	v, err := NewVerifier([]Pin{{Ref: testRef, Key: key}}, cryptoagility.NewSet(schemes...))
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSignVerify_RoundTrip(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		t.Fatal(err)
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ec := ecKey(t, elliptic.P384())
	covered := 0
	for _, tc := range []struct {
		key     crypto.Signer
		schemes []cryptoagility.Name
	}{
		{ec, []cryptoagility.Name{"ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512"}},
		{edKey, []cryptoagility.Name{"Ed25519"}},
		{rsaKey, rsaSchemes()},
	} {
		for _, scheme := range tc.schemes {
			covered++
			payload, err := newVerifier(t, tc.key.Public(), scheme).Verify(context.Background(), signSeed(t, tc.key, scheme, testRef))
			if err != nil {
				t.Errorf("%s: Verify = %v", scheme, err)
				continue
			}
			var got struct {
				Version int               `json:"version"`
				Scheme  string            `json:"signature_scheme"`
				Tenants []json.RawMessage `json:"tenants"`
			}
			if err := json.Unmarshal(payload, &got); err != nil {
				t.Fatal(err)
			}
			if got.Version != 1 || got.Scheme != string(scheme) || len(got.Tenants) != 1 {
				t.Errorf("%s: payload = %s", scheme, payload)
			}
		}
	}
	if covered != len(dsseSchemes) {
		t.Errorf("covered %d schemes of %d", covered, len(dsseSchemes))
	}
}

func rsaSchemes() []cryptoagility.Name {
	var names []cryptoagility.Name
	for name := range dsseSchemes {
		switch name {
		case "ECDSA-SHA256", "ECDSA-SHA384", "ECDSA-SHA512", "Ed25519":
		default:
			names = append(names, name)
		}
	}
	return names
}

func TestSign_RefusesDocumentNamingAnotherScheme(t *testing.T) {
	sign := signWith(ecKey(t, elliptic.P384()))
	document := []byte(`{"signature_scheme":"ECDSA-SHA256"}`)
	if _, err := Sign(context.Background(), document, "ECDSA-SHA384", testRef, sign); !errors.Is(err, ErrSchemeMismatch) {
		t.Errorf("Sign = %v, want ErrSchemeMismatch", err)
	}
	if _, err := Sign(context.Background(), document, "ECDSA-SHA256", testRef, sign); err != nil {
		t.Errorf("Sign with the scheme the document names = %v", err)
	}
}

func TestSign_Refusals(t *testing.T) {
	cause := errors.New("key store sealed")
	ok := signWith(ecKey(t, elliptic.P384()))
	for name, tc := range map[string]struct {
		document string
		scheme   cryptoagility.Name
		ref      KeyRef
		sign     SignFunc
		want     error
	}{
		"scheme":          {testDocument, "ML-DSA-65", testRef, ok, ErrSchemeRefused},
		"key reference":   {testDocument, "ECDSA-SHA384", KeyRef{Version: 1}, ok, ErrInvalidKeyRef},
		"document":        {"[]", "ECDSA-SHA384", testRef, ok, ErrInvalidDocument},
		"key store error": {testDocument, "ECDSA-SHA384", testRef, func(context.Context, []byte, cryptoagility.Name) ([]byte, error) { return nil, cause }, cause},
		"empty signature": {testDocument, "ECDSA-SHA384", testRef, func(context.Context, []byte, cryptoagility.Name) ([]byte, error) { return nil, nil }, ErrSignFailed},
	} {
		if out, err := Sign(context.Background(), []byte(tc.document), tc.scheme, tc.ref, tc.sign); !errors.Is(err, tc.want) || out != nil {
			t.Errorf("%s: Sign = %q, %v, want %v", name, out, err, tc.want)
		}
	}
}
